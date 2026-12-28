//! A clean profile knows no private server. A person previews a link's
//! server, confirms its fingerprint, and only then joins or adds a device
//! there. Wrong fingerprints, changed identities and links without trust
//! material store nothing.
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

fn clean(root: &Path, id: u8) -> Profile {
    Profile::open_servers(root, [id; 16], vec![]).unwrap()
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

/// A Join link naming `server` instead.
fn naming(server: Connection) -> String {
    Locator::Join {
        destination: Destination::Standalone(server),
        group: [7; 16],
        invite: [8; 16],
        expires: now() + 60_000,
    }
    .encode(Format::AppUri, now(), Context::Remote)
    .unwrap()
    .as_str()
    .to_owned()
}

async fn preview(p: &mut Profile, link: &str) -> Result<Value, &'static str> {
    call(p, Operation::ServersPreview, json!({ "locator": link })).await
}

async fn trust(
    p: &mut Profile,
    candidate: &Value,
    fingerprint: &str,
) -> Result<Value, &'static str> {
    call(
        p,
        Operation::ServersTrust,
        json!({"candidateId":candidate["candidateId"],"fingerprint":fingerprint}),
    )
    .await
}

async fn servers(p: &mut Profile) -> Vec<Value> {
    call(p, Operation::ServersList, json!({})).await.unwrap()["servers"]
        .as_array()
        .unwrap()
        .clone()
}

struct Desk {
    profile: Profile,
    handle: Value,
}

impl Desk {
    async fn open(root: &Path, e: &mousse_spaces_client::Endpoint, group: [u8; 16]) -> Self {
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
async fn a_clean_profile_trusts_a_confirmed_server_and_joins_there() {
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

    let mut phone = clean(phone_dir.path(), 2);
    assert!(servers(&mut phone).await.is_empty());
    // Without the server, the invitation cannot be used.
    assert_eq!(
        call(
            &mut phone,
            Operation::JoinPreview,
            json!({ "locator": link })
        )
        .await,
        Err("unsupported")
    );

    let seen = preview(&mut phone, &link).await.unwrap();
    assert_eq!(seen["trust"], "new");
    assert_eq!(seen["fingerprint"], fingerprint);
    assert_eq!(seen["host"], ip.to_string());
    assert_eq!(seen["port"], named(&link).origin.port());
    // Previewing trusts nothing.
    assert!(servers(&mut phone).await.is_empty());

    // A fingerprint other than the one shown: refused, nothing kept.
    assert_eq!(
        trust(&mut phone, &seen, &"ab".repeat(32)).await,
        Err("fingerprint_mismatch")
    );
    assert!(servers(&mut phone).await.is_empty());
    assert_eq!(
        trust(
            &mut phone,
            &json!({"candidateId":"00".repeat(16)}),
            &fingerprint
        )
        .await,
        Err("invalid_request")
    );

    let trusted = trust(&mut phone, &seen, &fingerprint).await.unwrap();
    assert_eq!(trusted["fingerprint"], fingerprint);
    assert_eq!(trusted["serverKey"], hex::encode(e.server.as_bytes()));
    let id = trusted["serverId"].clone();
    // Once known, the same server is known, and trusting it again changes nothing.
    let again = preview(&mut phone, &link).await.unwrap();
    assert_eq!(again["trust"], "known");
    assert_eq!(
        trust(&mut phone, &again, &fingerprint).await.unwrap(),
        trusted
    );
    let listed = servers(&mut phone).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["serverId"], id);
    assert_eq!(listed[0]["source"], "trusted");

    // The invitation now works as it always did.
    assert_eq!(
        call(
            &mut phone,
            Operation::JoinPreview,
            json!({ "locator": link })
        )
        .await
        .unwrap()["kind"],
        "standalone"
    );
    let joined = call(
        &mut phone,
        Operation::Join,
        json!({"operationId":"join-1","locator":link,"displayName":"Jo"}),
    )
    .await
    .unwrap();
    assert_eq!(joined["state"], "pending");
    // The host the person reviews is the host the invitation shows.
    let shown = call(
        &mut phone,
        Operation::JoinPreview,
        json!({ "locator": link }),
    )
    .await
    .unwrap();
    assert_eq!(
        call(
            &mut phone,
            Operation::ServerReview,
            json!({ "locator": link })
        )
        .await
        .unwrap()["host"],
        shown["host"]
    );

    // The owner approves; the phone is in the Group.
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

    // Kept in the profile, with no outside configuration: the server and
    // the Group joined there.
    drop(phone);
    let mut phone = clean(phone_dir.path(), 2);
    assert_eq!(servers(&mut phone).await[0]["serverId"], id);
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

    // The host's own server cannot be removed here; the added one can.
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
    assert_eq!(
        call(
            &mut phone,
            Operation::ServersRemove,
            json!({ "serverId": id })
        )
        .await
        .unwrap(),
        json!({})
    );
    assert!(servers(&mut phone).await.is_empty());
    assert_eq!(
        call(
            &mut phone,
            Operation::Join,
            json!({"operationId":"join-2","locator":link,"displayName":"Jo"}),
        )
        .await,
        Err("unsupported")
    );
    drop(phone);
    assert!(servers(&mut clean(phone_dir.path(), 2)).await.is_empty());

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_does_not_prove_the_link_or_changed_its_identity_is_refused() {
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
    let real = named(&link);
    let mut phone = clean(phone_dir.path(), 2);

    // Another signing key than the server's: it does not prove it.
    let other_key = naming(Connection {
        fingerprint: [0x5a; 32],
        ..real.clone()
    });
    let seen = preview(&mut phone, &other_key).await.unwrap();
    assert_eq!(seen["trust"], "new");
    assert_eq!(
        trust(&mut phone, &seen, &"5a".repeat(32)).await,
        Err("fingerprint_mismatch")
    );
    // Another TLS pin than the server's certificate.
    let other_pin = naming(Connection {
        trust: Trust::Pinned([0x6b; 32]),
        ..real.clone()
    });
    let seen = preview(&mut phone, &other_pin).await.unwrap();
    assert_eq!(
        trust(&mut phone, &seen, &hex::encode(real.fingerprint)).await,
        Err("fingerprint_mismatch")
    );
    assert!(servers(&mut phone).await.is_empty());

    // Nothing listens there.
    let closed = naming(Connection {
        origin: format!("https://{ip}:1").parse::<Origin>().unwrap(),
        ..real.clone()
    });
    let seen = preview(&mut phone, &closed).await.unwrap();
    assert_eq!(
        trust(&mut phone, &seen, &hex::encode(real.fingerprint)).await,
        Err("unreachable")
    );

    // A hosted invitation names no server to trust.
    let managed = Locator::Join {
        destination: Destination::Managed,
        group: [7; 16],
        invite: [8; 16],
        expires: now() + 60_000,
    }
    .encode(Format::AppUri, now(), Context::Remote)
    .unwrap();
    assert_eq!(
        preview(&mut phone, managed.as_str()).await,
        Err("trust_material_missing")
    );

    // Trusted once; the same address with another key or pin is never replaced.
    let seen = preview(&mut phone, &link).await.unwrap();
    trust(&mut phone, &seen, &hex::encode(real.fingerprint))
        .await
        .unwrap();
    for changed in [&other_key, &other_pin] {
        let seen = preview(&mut phone, changed).await.unwrap();
        assert_eq!(seen["trust"], "changed");
        assert_eq!(
            trust(&mut phone, &seen, seen["fingerprint"].as_str().unwrap()).await,
            Err("identity_changed")
        );
    }
    assert_eq!(servers(&mut phone).await.len(), 1);

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clean_phone_adds_itself_to_its_member_after_trusting_the_server() {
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

    let mut phone = clean(phone_dir.path(), 2);
    let add = json!({"action":"add","operationId":"phone-1","locator":link});
    // No server yet: nothing to add to.
    assert_eq!(
        call(&mut phone, Operation::Devices, add.clone()).await,
        Err("unsupported")
    );
    let seen = preview(&mut phone, &link).await.unwrap();
    assert_eq!(seen["trust"], "new");
    let fingerprint = seen["fingerprint"].as_str().unwrap().to_owned();
    trust(&mut phone, &seen, &fingerprint).await.unwrap();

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
    // After a restart the Group is still there, on the server kept in the profile.
    drop(phone);
    let mut phone = clean(phone_dir.path(), 2);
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

fn setup_link(server: Connection) -> String {
    Locator::Setup(server)
        .encode(Format::Paste, now(), Context::Remote)
        .unwrap()
        .as_str()
        .to_owned()
}

/// `groups.connect` with a setup link and a code that is never used here.
async fn connect(p: &mut Profile, link: &str) -> Result<Value, &'static str> {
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
}

async fn review(p: &mut Profile, link: &str) -> Result<Value, &'static str> {
    call(p, Operation::ServerReview, json!({ "locator": link })).await
}

async fn trust_reviewed(
    p: &mut Profile,
    op: &str,
    candidate: &Value,
    fingerprint: &str,
) -> Result<Value, &'static str> {
    call(
        p,
        Operation::ServerTrust,
        json!({"operationId":op,"candidateId":candidate["candidateId"],"fingerprint":fingerprint}),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_desktop_reviews_a_setup_link_and_connect_then_verifies_it() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let (e, stop, task) = serve_lan(Service::open(data.path()).unwrap(), ip).await;
    let root = tempfile::tempdir().unwrap();
    let real = connection_of(&e);
    let link = setup_link(real.clone());
    let fingerprint = hex::encode(real.fingerprint);
    let mut desk = clean(root.path(), 1);

    // No server saved: connect reads the link alone and contacts nothing.
    let first = connect(&mut desk, &link).await.unwrap();
    assert_eq!(first["trust"], "new");
    assert_eq!(first["fingerprint"], fingerprint);
    assert_eq!(first["host"], format!("{ip}:{}", real.origin.port()));
    assert!(servers(&mut desk).await.is_empty());

    // Review reaches the server and proves its key, and saves nothing.
    let reviewed = review(&mut desk, &link).await.unwrap();
    let mut keys: Vec<_> = reviewed.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        ["candidateId", "expires", "fingerprint", "host", "network"]
    );
    assert_eq!(reviewed["fingerprint"], fingerprint);
    assert_eq!(reviewed["network"], "private");
    assert!(reviewed["expires"].as_u64().unwrap() > now());
    assert!(servers(&mut desk).await.is_empty());

    // A fingerprint other than the reviewed one saves nothing.
    assert_eq!(
        trust_reviewed(&mut desk, "trust-1", &reviewed, &"ab".repeat(32)).await,
        Err("fingerprint_mismatch")
    );
    assert!(servers(&mut desk).await.is_empty());
    // Only a reviewed candidate can be trusted this way.
    let previewed = preview(&mut desk, &link).await.unwrap();
    assert_eq!(
        trust_reviewed(&mut desk, "trust-x", &previewed, &fingerprint).await,
        Err("invalid_request")
    );

    let trusted = json!({"state":"trusted"});
    assert_eq!(
        trust_reviewed(&mut desk, "trust-1", &reviewed, &fingerprint)
            .await
            .unwrap(),
        trusted
    );
    // The same operation again, as after a lost reply.
    assert_eq!(
        trust_reviewed(&mut desk, "trust-1", &reviewed, &fingerprint)
            .await
            .unwrap(),
        trusted
    );
    assert_eq!(servers(&mut desk).await.len(), 1);
    assert_eq!(
        connect(&mut desk, &link).await.unwrap()["trust"],
        "verified"
    );

    // The same address with another key: changed, and never reviewed into place.
    let other = setup_link(Connection {
        fingerprint: [0x5a; 32],
        ..real.clone()
    });
    assert_eq!(
        connect(&mut desk, &other).await.unwrap()["trust"],
        "changed"
    );
    assert_eq!(review(&mut desk, &other).await, Err("identity_changed"));

    // After a restart, from client.sqlite alone.
    drop(desk);
    let mut desk = clean(root.path(), 1);
    assert_eq!(
        connect(&mut desk, &link).await.unwrap()["trust"],
        "verified"
    );
    assert_eq!(preview(&mut desk, &link).await.unwrap()["trust"], "known");
    assert_eq!(
        trust_reviewed(
            &mut desk,
            "trust-1",
            &json!({"candidateId":"00".repeat(16)}),
            &fingerprint
        )
        .await
        .unwrap(),
        trusted
    );

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_link_is_reviewed_and_trusted_like_any_other() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let (e, stop, task) = serve_lan(Service::open(data.path()).unwrap(), ip).await;
    let root = tempfile::tempdir().unwrap();
    let real = connection_of(&e);
    let link = Locator::AddDevice {
        connection: real.clone(),
        group: [1; 16],
        member: [2; 16],
        expires: now() + 60_000,
    }
    .encode(Format::AppUri, now(), Context::Remote)
    .unwrap()
    .as_str()
    .to_owned();
    let mut phone = clean(root.path(), 2);
    let reviewed = review(&mut phone, &link).await.unwrap();
    assert_eq!(reviewed["fingerprint"], hex::encode(real.fingerprint));
    assert_eq!(
        trust_reviewed(
            &mut phone,
            "trust-1",
            &reviewed,
            reviewed["fingerprint"].as_str().unwrap()
        )
        .await
        .unwrap(),
        json!({"state":"trusted"})
    );
    assert_eq!(preview(&mut phone, &link).await.unwrap()["trust"], "known");

    let _ = stop.send(());
    let _ = task.await;
}
