//! A fresh profile knows no private server. A link's preview says how the
//! profile knows its server; `groups.server.review` reaches it and proves
//! its key, and only `groups.server.trust`, with the fingerprint the person
//! confirmed, keeps it. Then a join or a device add works as it always did.
//! Wrong keys, pins and fingerprints, changed identities, expired links and
//! blocked addresses store nothing.
mod common;

use common::{key, lan_ip, serve_lan};
use mousse_spaces_client::{Enrollment, Operation, Profile};
use serde_json::{json, Value};
use spaces_client::locator::{Connection, Context, Destination, Format, Locator, Origin, Trust};
use spaces_store::Service;
use std::path::Path;

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

fn now() -> u64 {
    spaces_client::now().unwrap()
}

/// A fresh install: its private folder and profile ID, no server.
fn fresh(root: &Path, id: u8) -> Profile {
    private(root);
    Profile::open_servers(root, [id; 16], vec![]).unwrap()
}

/// A profile folder only its owner may enter, as the profile requires.
fn private(root: &Path) {
    #[cfg(unix)]
    common::protect(root, 0o700);
    #[cfg(not(unix))]
    let _ = root;
}

/// The server `e` as a link names it.
fn connection_of(e: &mousse_spaces_client::Endpoint) -> Connection {
    let pin = match &e.trust {
        mousse_spaces_client::Trust::Pinned { spki, .. } => *spki,
        _ => panic!("a pinned test server"),
    };
    Connection {
        origin: format!("https://{}", e.address).parse().unwrap(),
        fingerprint: e.server.fingerprint(),
        trust: Trust::Pinned(pin),
    }
}

/// The server a link names.
fn named(link: &str) -> Connection {
    match Locator::parse(link, now(), Context::Remote).unwrap() {
        Locator::Join {
            destination: Destination::Standalone(c),
            ..
        }
        | Locator::AddDevice { connection: c, .. } => c,
        _ => panic!("no server in the link"),
    }
}

/// A Join link naming `server`, valid for `ms` more.
fn naming(server: Connection, ms: u64) -> String {
    Locator::Join {
        destination: Destination::Standalone(server),
        group: [7; 16],
        invite: [8; 16],
        expires: now() + ms,
    }
    .encode(Format::AppUri, now(), Context::Remote)
    .unwrap()
    .as_str()
    .to_owned()
}

fn setup_link(server: Connection) -> String {
    Locator::Setup(server)
        .encode(Format::Paste, now(), Context::Remote)
        .unwrap()
        .as_str()
        .to_owned()
}

async fn preview(p: &mut Profile, link: &str) -> Result<Value, &'static str> {
    call(p, Operation::JoinPreview, json!({ "locator": link })).await
}

async fn review(p: &mut Profile, link: &str) -> Result<Value, &'static str> {
    call(p, Operation::ServerReview, json!({ "locator": link })).await
}

async fn trust(
    p: &mut Profile,
    op: &str,
    reviewed: &Value,
    fingerprint: &str,
) -> Result<Value, &'static str> {
    call(
        p,
        Operation::ServerTrust,
        json!({"operationId":op,"candidateId":reviewed["candidateId"],"fingerprint":fingerprint}),
    )
    .await
}

/// Review and trust the server a link names, as the person confirmed it.
async fn trusted(p: &mut Profile, op: &str, link: &str) {
    let reviewed = review(p, link).await.unwrap();
    let fingerprint = reviewed["fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(
        trust(p, op, &reviewed, &fingerprint).await.unwrap(),
        json!({"state":"trusted"})
    );
}

async fn servers(p: &mut Profile) -> Vec<Value> {
    call(p, Operation::ServersList, json!({})).await.unwrap()["servers"]
        .as_array()
        .unwrap()
        .clone()
}

/// `groups.connect` with a setup link and a code that is never used here.
async fn connect(p: &mut Profile, link: &str) -> Value {
    let handle = call(
        p,
        Operation::Protect,
        json!({ "value": format!("{link} CODE-1234") }),
    )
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

struct Desk {
    profile: Profile,
    handle: Value,
}

impl Desk {
    async fn open(root: &Path, e: &mousse_spaces_client::Endpoint, group: [u8; 16]) -> Self {
        private(root);
        let mut profile = Profile::open(
            root,
            [1; 16],
            e.clone(),
            vec![Enrollment {
                group,
                signer: Box::new(key(3)),
            }],
        )
        .unwrap();
        let handle = call(&mut profile, Operation::List, json!({}))
            .await
            .unwrap()["groups"][0]["groupId"]
            .clone();
        Self { profile, handle }
    }

    async fn invitation(&mut self) -> String {
        let issue = json!({"groupId":self.handle,"opId":"invite-1","action":"invite.issue",
            "purpose":"member","expires":now() + 3_600_000});
        call(&mut self.profile, Operation::Invite, issue)
            .await
            .unwrap()["locator"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_profile_previews_reviews_trusts_and_joins() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (desk_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut desk = Desk::open(desk_dir.path(), &e, atlas.group).await;
    let link = desk.invitation().await;
    let fingerprint = hex::encode(named(&link).fingerprint);

    // A fresh profile opens with no server, and previews offline.
    let mut phone = fresh(phone_dir.path(), 2);
    assert!(servers(&mut phone).await.is_empty());
    let shown = preview(&mut phone, &link).await.unwrap();
    assert_eq!(shown["kind"], "standalone");
    assert_eq!(shown["trust"], "new");
    assert_eq!(shown["fingerprint"], fingerprint);
    // Without the server's trust there is nothing to join.
    let join = json!({"operationId":"join-1","locator":link,"displayName":"Jo"});
    assert_eq!(
        call(&mut phone, Operation::Join, join.clone()).await,
        Err("trust_failed")
    );

    // Review reaches the server, shows the preview's host and saves nothing.
    let reviewed = review(&mut phone, &link).await.unwrap();
    let mut keys: Vec<_> = reviewed.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        ["candidateId", "expires", "fingerprint", "host", "network"]
    );
    assert_eq!(reviewed["host"], shown["host"]);
    assert_eq!(reviewed["fingerprint"], fingerprint);
    assert_eq!(reviewed["network"], "private");
    assert!(reviewed["expires"].as_u64().unwrap() > now());
    assert!(servers(&mut phone).await.is_empty());
    assert_eq!(preview(&mut phone, &link).await.unwrap()["trust"], "new");

    // Another fingerprint than the reviewed one: trust_failed, nothing kept.
    assert_eq!(
        trust(&mut phone, "trust-1", &reviewed, &"ab".repeat(32)).await,
        Err("trust_failed")
    );
    assert!(servers(&mut phone).await.is_empty());
    assert_eq!(
        trust(
            &mut phone,
            "trust-x",
            &json!({"candidateId":"00".repeat(16)}),
            &fingerprint
        )
        .await,
        Err("invalid_request")
    );

    let ok = json!({"state":"trusted"});
    assert_eq!(
        trust(&mut phone, "trust-1", &reviewed, &fingerprint)
            .await
            .unwrap(),
        ok
    );
    // The same call again, as after a lost answer.
    assert_eq!(
        trust(&mut phone, "trust-1", &reviewed, &fingerprint)
            .await
            .unwrap(),
        ok
    );
    // The same operation with another fingerprint is a conflict, never
    // "trusted" for a server it did not save.
    assert_eq!(
        trust(&mut phone, "trust-1", &reviewed, &"cd".repeat(32)).await,
        Err("id_conflict")
    );
    assert_eq!(servers(&mut phone).await.len(), 1);
    assert_eq!(preview(&mut phone, &link).await.unwrap()["trust"], "known");

    // The invitation now joins as it always did.
    assert_eq!(
        call(&mut phone, Operation::Join, join).await.unwrap()["state"],
        "pending"
    );
    let request = call(
        &mut desk.profile,
        Operation::PendingList,
        json!({"groupId":desk.handle}),
    )
    .await
    .unwrap()["requests"][0]
        .clone();
    let revision = call(
        &mut desk.profile,
        Operation::Info,
        json!({"groupId":desk.handle}),
    )
    .await
    .unwrap()["revision"]
        .clone();
    call(
        &mut desk.profile,
        Operation::PendingDecide,
        json!({"groupId":desk.handle,"opId":"decide-1","expectedRevision":revision,
            "requestId":request["requestId"],"approve":true}),
    )
    .await
    .unwrap();
    let joined = call(
        &mut phone,
        Operation::JoinStatus,
        json!({"operationId":"join-1"}),
    )
    .await
    .unwrap();
    assert_eq!(joined["state"], "joined");

    // After a restart: the server and the Group joined there, from
    // client.sqlite alone, and the same trust answers the same.
    drop(phone);
    let mut phone = fresh(phone_dir.path(), 2);
    assert_eq!(preview(&mut phone, &link).await.unwrap()["trust"], "known");
    assert_eq!(
        call(
            &mut phone,
            Operation::Info,
            json!({"groupId":joined["groupId"]})
        )
        .await
        .unwrap()["name"],
        "Atlas"
    );
    assert_eq!(
        trust(
            &mut phone,
            "trust-1",
            &json!({"candidateId":"00".repeat(16)}),
            &fingerprint
        )
        .await
        .unwrap(),
        ok
    );

    // Only servers added here can be removed; then the link is new again.
    let desk_servers = servers(&mut desk.profile).await;
    assert_eq!(desk_servers[0]["source"], "config");
    assert_eq!(
        call(
            &mut desk.profile,
            Operation::ServersRemove,
            json!({"serverId":desk_servers[0]["serverId"]}),
        )
        .await,
        Err("unsupported")
    );
    let id = servers(&mut phone).await[0]["serverId"].clone();
    call(
        &mut phone,
        Operation::ServersRemove,
        json!({ "serverId": id }),
    )
    .await
    .unwrap();
    assert_eq!(preview(&mut phone, &link).await.unwrap()["trust"], "new");
    assert_eq!(
        call(
            &mut phone,
            Operation::Join,
            json!({"operationId":"join-2","locator":link,"displayName":"Jo"}),
        )
        .await,
        Err("trust_failed")
    );

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_does_not_prove_the_link_is_refused_and_nothing_is_kept() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let (e, stop, task) = serve_lan(Service::open(data.path()).unwrap(), ip).await;
    let root = tempfile::tempdir().unwrap();
    let real = connection_of(&e);
    let mut phone = fresh(root.path(), 2);

    // Another signing key, another TLS pin: the server proves neither.
    let other_key = naming(
        Connection {
            fingerprint: [0x5a; 32],
            ..real.clone()
        },
        60_000,
    );
    let other_pin = naming(
        Connection {
            trust: Trust::Pinned([0x6b; 32]),
            ..real.clone()
        },
        60_000,
    );
    for wrong in [&other_key, &other_pin] {
        assert_eq!(review(&mut phone, wrong).await, Err("trust_failed"));
    }
    // Nothing listens there.
    let closed = naming(
        Connection {
            origin: format!("https://{ip}:1").parse::<Origin>().unwrap(),
            ..real.clone()
        },
        60_000,
    );
    assert_eq!(review(&mut phone, &closed).await, Err("unavailable"));
    // A blocked address is refused before anything is sent, or cannot be
    // named in a link at all.
    let blocked = format!("https://169.254.169.254:{}", real.origin.port()).parse::<Origin>();
    if let Ok(origin) = blocked {
        let link = Locator::Join {
            destination: Destination::Standalone(Connection {
                origin,
                ..real.clone()
            }),
            group: [7; 16],
            invite: [8; 16],
            expires: now() + 60_000,
        }
        .encode(Format::AppUri, now(), Context::Remote);
        if let Ok(link) = link {
            assert_eq!(
                review(&mut phone, link.as_str()).await,
                Err("blocked_address")
            );
        }
    }
    // An expired link is neither previewed nor reviewed.
    let stale = Locator::Join {
        destination: Destination::Standalone(real.clone()),
        group: [7; 16],
        invite: [8; 16],
        expires: now() - 1_000,
    }
    .encode(Format::AppUri, now() - 2_000, Context::Remote)
    .unwrap();
    assert_eq!(review(&mut phone, stale.as_str()).await, Err("expired"));
    assert_eq!(preview(&mut phone, stale.as_str()).await, Err("expired"));
    // A hosted invitation names no server to review.
    let managed = Locator::Join {
        destination: Destination::Managed,
        group: [7; 16],
        invite: [8; 16],
        expires: now() + 60_000,
    }
    .encode(Format::AppUri, now(), Context::Remote)
    .unwrap();
    assert_eq!(
        review(&mut phone, managed.as_str()).await,
        Err("unsupported")
    );
    assert!(servers(&mut phone).await.is_empty());

    // Trusted once; then another key or pin there is changed, never asked again.
    let link = naming(real.clone(), 60_000);
    trusted(&mut phone, "trust-1", &link).await;
    for changed in [&other_key, &other_pin] {
        assert_eq!(
            preview(&mut phone, changed).await.unwrap()["trust"],
            "changed"
        );
        assert_eq!(review(&mut phone, changed).await, Err("changed"));
    }
    // The same key at another address is changed too.
    let moved = naming(
        Connection {
            origin: format!("https://{ip}:2").parse::<Origin>().unwrap(),
            ..real.clone()
        },
        60_000,
    );
    assert_eq!(
        preview(&mut phone, &moved).await.unwrap()["trust"],
        "changed"
    );
    assert_eq!(servers(&mut phone).await.len(), 1);

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_between_review_and_trust_keeps_nothing() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let (e, stop, task) = serve_lan(Service::open(data.path()).unwrap(), ip).await;
    let root = tempfile::tempdir().unwrap();
    let link = naming(connection_of(&e), 60_000);
    let mut phone = fresh(root.path(), 2);
    let reviewed = review(&mut phone, &link).await.unwrap();
    let fingerprint = reviewed["fingerprint"].as_str().unwrap().to_owned();
    // Gone before trust: nothing was kept and the review must be done again.
    drop(phone);
    let mut phone = fresh(root.path(), 2);
    assert_eq!(
        trust(&mut phone, "trust-1", &reviewed, &fingerprint).await,
        Err("invalid_request")
    );
    assert!(servers(&mut phone).await.is_empty());
    assert_eq!(preview(&mut phone, &link).await.unwrap()["trust"], "new");
    // Trusted: after a restart, all of it is there and the same call agrees.
    trusted(&mut phone, "trust-1", &link).await;
    drop(phone);
    let mut phone = fresh(root.path(), 2);
    assert_eq!(servers(&mut phone).await.len(), 1);
    assert_eq!(
        trust(&mut phone, "trust-1", &reviewed, &fingerprint)
            .await
            .unwrap(),
        json!({"state":"trusted"})
    );

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_phone_adds_itself_from_a_device_link_after_trusting_its_server() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (desk_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut desk = Desk::open(desk_dir.path(), &e, atlas.group).await;
    let link = call(
        &mut desk.profile,
        Operation::Devices,
        json!({"action":"link","groupId":desk.handle}),
    )
    .await
    .unwrap()["locator"]
        .as_str()
        .unwrap()
        .to_owned();

    // The desktop's flow: preview, then review and trust the same link.
    let mut phone = fresh(phone_dir.path(), 2);
    let shown = preview(&mut phone, &link).await.unwrap();
    assert_eq!(shown["kind"], "device");
    assert_eq!(shown["trust"], "new");
    let add = json!({"action":"add","operationId":"phone-1","locator":link});
    assert_eq!(
        call(&mut phone, Operation::Devices, add.clone()).await,
        Err("trust_failed")
    );
    let reviewed = review(&mut phone, &link).await.unwrap();
    assert_eq!(reviewed["host"], shown["host"]);
    trusted(&mut phone, "trust-1", &link).await;
    assert_eq!(preview(&mut phone, &link).await.unwrap()["trust"], "known");

    let pending = call(&mut phone, Operation::Devices, add.clone())
        .await
        .unwrap();
    assert_eq!(pending["state"], "pending");
    let request = call(
        &mut desk.profile,
        Operation::Devices,
        json!({"action":"list","groupId":desk.handle}),
    )
    .await
    .unwrap()["requests"][0]
        .clone();
    assert_eq!(request["comparison"], pending["comparison"]);
    let info = call(
        &mut desk.profile,
        Operation::Info,
        json!({"groupId":desk.handle}),
    )
    .await
    .unwrap();
    call(
        &mut desk.profile,
        Operation::Devices,
        json!({"action":"approve","groupId":desk.handle,"opId":"approve-1",
            "expectedRevision":info["revision"],"requestId":request["requestId"]}),
    )
    .await
    .unwrap();
    let added = call(&mut phone, Operation::Devices, add).await.unwrap();
    assert_eq!(added["state"], "added");
    drop(phone);
    let mut phone = fresh(phone_dir.path(), 2);
    assert_eq!(
        call(
            &mut phone,
            Operation::Info,
            json!({"groupId":added["groupId"]})
        )
        .await
        .unwrap()["name"],
        "Atlas"
    );

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_says_whether_a_setup_link_names_a_saved_server() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let (e, stop, task) = serve_lan(Service::open(data.path()).unwrap(), ip).await;
    let root = tempfile::tempdir().unwrap();
    let real = connection_of(&e);
    let link = setup_link(real.clone());
    let mut desk = fresh(root.path(), 1);

    // No server saved: connect reads the link alone and contacts nothing.
    let first = connect(&mut desk, &link).await;
    assert_eq!(first["trust"], "new");
    assert_eq!(first["fingerprint"], hex::encode(real.fingerprint));
    // A setup link is reviewed and trusted like any other.
    let reviewed = review(&mut desk, &link).await.unwrap();
    assert_eq!(reviewed["network"], "private");
    trusted(&mut desk, "trust-1", &link).await;
    assert_eq!(connect(&mut desk, &link).await["trust"], "verified");
    let other = setup_link(Connection {
        fingerprint: [0x5a; 32],
        ..real.clone()
    });
    assert_eq!(connect(&mut desk, &other).await["trust"], "changed");
    // After a restart, from client.sqlite alone.
    drop(desk);
    let mut desk = fresh(root.path(), 1);
    assert_eq!(connect(&mut desk, &link).await["trust"], "verified");

    let _ = stop.send(());
    let _ = task.await;
}
