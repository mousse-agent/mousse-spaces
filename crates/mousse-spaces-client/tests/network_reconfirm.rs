//! A server trusted by host name on a public address, later found on a
//! private one (split DNS at home), is reached there only after review finds
//! it there and the person trusts it again. Without that it stays blocked; a
//! changed key is never trusted this way.
mod common;

use common::{key, lan_ip, serve_named};
use mousse_spaces_client::{Address, Endpoint, Enrollment, Operation, Profile};
use serde_json::{json, Value};
use spaces_client::locator::{Connection, Context, Destination, Format, Locator, Origin};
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

fn fresh(root: &Path) -> Profile {
    private(root);
    Profile::open_servers(root, [2; 16], vec![]).unwrap()
}

/// A profile folder only its owner may enter, as the profile requires.
fn private(root: &Path) {
    #[cfg(unix)]
    common::protect(root, 0o700);
    #[cfg(not(unix))]
    let _ = root;
}

/// The test server `e` dialed by `host`, as it expects.
fn by_name(e: &Endpoint, host: &str) -> Endpoint {
    let Address::Socket(at) = e.address else {
        panic!("a test server on an address")
    };
    Endpoint {
        address: Address::Name {
            host: host.into(),
            port: at.port(),
        },
        ..e.clone()
    }
}

/// `link` with its server named `host` instead, and `fingerprint` if given.
fn renamed(link: &str, host: &str, fingerprint: Option<[u8; 32]>) -> String {
    let Locator::Join {
        destination: Destination::Standalone(c),
        group,
        invite,
        expires,
    } = Locator::parse(link, now(), Context::Remote).unwrap()
    else {
        panic!("a private invitation")
    };
    let origin: Origin = format!("https://{host}:{}", c.origin.port())
        .parse()
        .unwrap();
    Locator::Join {
        destination: Destination::Standalone(Connection {
            origin,
            fingerprint: fingerprint.unwrap_or(c.fingerprint),
            trust: c.trust,
        }),
        group,
        invite,
        expires,
    }
    .encode(Format::AppUri, now(), Context::Remote)
    .unwrap()
    .as_str()
    .to_owned()
}

async fn review(p: &mut Profile, link: &str) -> Result<Value, &'static str> {
    call(p, Operation::ServerReview, json!({ "locator": link })).await
}

async fn trust(
    p: &mut Profile,
    op: &str,
    reviewed: &Value,
    fp: &str,
) -> Result<Value, &'static str> {
    call(
        p,
        Operation::ServerTrust,
        json!({"operationId":op,"candidateId":reviewed["candidateId"],"fingerprint":fp}),
    )
    .await
}

async fn join(p: &mut Profile, op: &str, link: &str) -> Result<Value, &'static str> {
    call(
        p,
        Operation::Join,
        json!({"operationId":op,"locator":link,"displayName":"Jo"}),
    )
    .await
}

fn network(root: &Path) -> String {
    rusqlite::Connection::open(root.join("client.sqlite"))
        .unwrap()
        .query_row("SELECT network FROM trusted_servers", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_known_public_server_found_on_a_private_address_is_reached_there_after_trust() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    // The server by a host name, which resolves to its private address;
    // the desktop dials it by that name too.
    let host = "spaces.reconfirm.invalid";
    spaces_client::resolve_name_for_tests(host, vec![ip]);
    let (e, stop, task) = serve_named(store, ip, host).await;
    let e = by_name(&e, host);
    let (desk_dir, root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    private(desk_dir.path());
    let mut desk = Profile::open(
        desk_dir.path(),
        [1; 16],
        e.clone(),
        vec![Enrollment {
            group: atlas.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let handle =
        call(&mut desk, Operation::List, json!({})).await.unwrap()["groups"][0]["groupId"].clone();
    let issue = json!({"groupId":handle,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":now() + 3_600_000});
    let invitation = call(&mut desk, Operation::Invite, issue).await.unwrap()["locator"]
        .as_str()
        .unwrap()
        .to_owned();
    let link = renamed(&invitation, host, None);
    let mut phone = fresh(root.path());
    let reviewed = review(&mut phone, &link).await.unwrap();
    let fp = reviewed["fingerprint"].as_str().unwrap().to_owned();
    trust(&mut phone, "trust-1", &reviewed, &fp).await.unwrap();

    // As if it had been trusted on mobile data, or kept before the network
    // was: public.
    drop(phone);
    rusqlite::Connection::open(root.path().join("client.sqlite"))
        .unwrap()
        .execute("UPDATE trusted_servers SET network='public'", [])
        .unwrap();
    let mut phone = fresh(root.path());
    assert_eq!(
        join(&mut phone, "join-1", &link).await,
        Err("blocked_address")
    );

    // Review finds it on the private address; until the person trusts that,
    // it stays blocked.
    let preview = call(
        &mut phone,
        Operation::JoinPreview,
        json!({ "locator": link }),
    )
    .await
    .unwrap();
    assert_eq!(preview["trust"], "known");
    let found = review(&mut phone, &link).await.unwrap();
    assert_eq!(found["network"], "private");
    assert_eq!(
        join(&mut phone, "join-2", &link).await,
        Err("blocked_address")
    );

    // Trusted again: reached on the private address, and kept so.
    assert_eq!(
        trust(&mut phone, "trust-2", &found, &fp).await.unwrap(),
        json!({"state":"trusted"})
    );
    assert_eq!(
        join(&mut phone, "join-3", &link).await.unwrap()["state"],
        "pending"
    );
    // The same operation answers the same; with another fingerprint it conflicts.
    assert_eq!(
        trust(&mut phone, "trust-2", &found, &fp).await.unwrap(),
        json!({"state":"trusted"})
    );
    assert_eq!(
        trust(&mut phone, "trust-2", &found, &"ab".repeat(32)).await,
        Err("id_conflict")
    );
    drop(phone);
    assert_eq!(network(root.path()), "private");

    // Another key at that name is changed: neither reviewed nor trusted.
    let mut phone = fresh(root.path());
    let changed = renamed(&invitation, host, Some([0x5a; 32]));
    assert_eq!(
        call(
            &mut phone,
            Operation::JoinPreview,
            json!({ "locator": changed })
        )
        .await
        .unwrap()["trust"],
        "changed"
    );
    assert_eq!(review(&mut phone, &changed).await, Err("changed"));
    assert_eq!(
        trust(
            &mut phone,
            "trust-3",
            &json!({"candidateId":"00".repeat(16)}),
            &"5a".repeat(32)
        )
        .await,
        Err("invalid_request")
    );
    drop(phone);
    assert_eq!(network(root.path()), "private");

    let _ = stop.send(());
    let _ = task.await;
}

/// The Group's row in this profile's list.
async fn listed(p: &mut Profile, group: &Value) -> Value {
    call(p, Operation::List, json!({})).await.unwrap()["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["groupId"] == *group)
        .cloned()
        .unwrap()
}

/// A member with no link reviews its Group's server by the Group itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_reconfirms_its_groups_server_by_the_group_while_it_is_blocked() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    // The server by a host name, which resolves to its private address;
    // the desktop dials it by that name too.
    let host = "spaces.member-reconfirm.invalid";
    spaces_client::resolve_name_for_tests(host, vec![ip]);
    let (e, stop, task) = serve_named(store, ip, host).await;
    let e = by_name(&e, host);
    let (desk_dir, root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    private(desk_dir.path());
    let mut desk = Profile::open(
        desk_dir.path(),
        [1; 16],
        e.clone(),
        vec![Enrollment {
            group: atlas.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let handle =
        call(&mut desk, Operation::List, json!({})).await.unwrap()["groups"][0]["groupId"].clone();
    let issue = json!({"groupId":handle,"opId":"invite-1","action":"invite.issue",
        "purpose":"member","expires":now() + 3_600_000});
    let invitation = call(&mut desk, Operation::Invite, issue).await.unwrap()["locator"]
        .as_str()
        .unwrap()
        .to_owned();
    let link = renamed(&invitation, host, None);

    // Joined by that name.
    let mut phone = fresh(root.path());
    let reviewed = review(&mut phone, &link).await.unwrap();
    let fp = reviewed["fingerprint"].as_str().unwrap().to_owned();
    trust(&mut phone, "trust-1", &reviewed, &fp).await.unwrap();
    join(&mut phone, "join-1", &link).await.unwrap();
    let request = call(&mut desk, Operation::PendingList, json!({"groupId":handle}))
        .await
        .unwrap()["requests"][0]
        .clone();
    let revision = call(&mut desk, Operation::Info, json!({"groupId":handle}))
        .await
        .unwrap()["revision"]
        .clone();
    call(
        &mut desk,
        Operation::PendingDecide,
        json!({"groupId":handle,"opId":"decide-1","expectedRevision":revision,
            "requestId":request["requestId"],"approve":true}),
    )
    .await
    .unwrap();
    let group = call(
        &mut phone,
        Operation::JoinStatus,
        json!({"operationId":"join-1"}),
    )
    .await
    .unwrap()["groupId"]
        .clone();

    // Kept as public; the name now gives the private address: blocked.
    drop(phone);
    rusqlite::Connection::open(root.path().join("client.sqlite"))
        .unwrap()
        .execute("UPDATE trusted_servers SET network='public'", [])
        .unwrap();
    let mut phone = fresh(root.path());
    assert_eq!(
        listed(&mut phone, &group).await["unreachable"],
        "blocked_address"
    );

    // Exactly one of a link or a Group; one this profile keeps from a link.
    for both_or_neither in [json!({}), json!({"locator":link,"groupId":group})] {
        assert_eq!(
            call(&mut phone, Operation::ServerReview, both_or_neither).await,
            Err("invalid_request")
        );
    }
    assert_eq!(
        call(
            &mut phone,
            Operation::ServerReview,
            json!({"groupId":"00".repeat(16)})
        )
        .await,
        Err("not_available")
    );
    let by_group = call(
        &mut phone,
        Operation::ServerReview,
        json!({ "groupId": group }),
    )
    .await
    .unwrap();
    assert_eq!(by_group["network"], "private");
    assert_eq!(by_group["fingerprint"], fp);
    assert_eq!(by_group["host"], reviewed["host"]);
    // Still blocked until the person trusts it.
    assert_eq!(
        listed(&mut phone, &group).await["unreachable"],
        "blocked_address"
    );
    assert_eq!(
        trust(&mut phone, "trust-2", &by_group, &fp).await.unwrap(),
        json!({"state":"trusted"})
    );
    // Read in the same process, and again after a restart.
    let row = listed(&mut phone, &group).await;
    assert!(row.get("unreachable").is_none(), "{row}");
    assert_eq!(row["name"], "Atlas");
    drop(phone);
    let mut phone = fresh(root.path());
    let row = listed(&mut phone, &group).await;
    assert!(row.get("unreachable").is_none(), "{row}");

    // The desktop's own Group is on a server it was given, not one from a
    // link: there is nothing to review that way.
    assert_eq!(
        call(
            &mut desk,
            Operation::ServerReview,
            json!({ "groupId": handle })
        )
        .await,
        Err("not_available")
    );

    let _ = stop.send(());
    let _ = task.await;
}
