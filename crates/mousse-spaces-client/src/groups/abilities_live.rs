//! Device abilities against a real single-server Group: this device's
//! record goes into its owner stream sealed like every owner entry, is read
//! back as this device's, is written once for the same words, and a newer
//! record withdraws what an older one said.
use super::abilities::{self, APPROVALS_UNCAPPED, BOT_TEXT_UNCAPPED};
use crate::{Enrollment, Operation, Profile};
use common::{key, serve};
use serde_json::{json, Value};
use spaces_store::Service;
use std::collections::BTreeSet;

#[path = "../../tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod common;

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_announces_once_withdraws_and_the_gate_follows() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut mina = Profile::open(
        root.path(),
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let listed = call(&mut mina, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    // The local genesis, a live watch, and this device's seal key enrolled.
    let watch = json!({"groupId": handle, "channelIds": [hex::encode(g.general)]}).to_string();
    let (_, _watch) = super::watch(&mut mina, &watch).await.unwrap();
    call(
        &mut mina,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();

    // Nothing announced yet: the old caps hold.
    assert!(!abilities::uncapped_in(&mut mina, &handle, APPROVALS_UNCAPPED).await);
    // Announced by the only device: it counts.
    let one = set(&[APPROVALS_UNCAPPED]);
    assert!(abilities::publish_in(&mut mina, &handle, &one)
        .await
        .unwrap());
    assert!(abilities::uncapped_in(&mut mina, &handle, APPROVALS_UNCAPPED).await);
    assert!(!abilities::uncapped_in(&mut mina, &handle, BOT_TEXT_UNCAPPED).await);
    // The same words again write nothing.
    assert!(!abilities::publish_in(&mut mina, &handle, &one)
        .await
        .unwrap());
    // Both now, then none: the newest record is what the device says.
    let both = set(&[APPROVALS_UNCAPPED, BOT_TEXT_UNCAPPED]);
    assert!(abilities::publish_in(&mut mina, &handle, &both)
        .await
        .unwrap());
    assert!(abilities::uncapped_in(&mut mina, &handle, BOT_TEXT_UNCAPPED).await);
    assert!(abilities::publish_in(&mut mina, &handle, &set(&[]))
        .await
        .unwrap());
    assert!(!abilities::uncapped_in(&mut mina, &handle, APPROVALS_UNCAPPED).await);
    assert!(!abilities::uncapped_in(&mut mina, &handle, BOT_TEXT_UNCAPPED).await);
    // Announced again after a withdrawal: a new entry, not a conflict.
    assert!(abilities::publish_in(&mut mina, &handle, &one)
        .await
        .unwrap());
    assert!(abilities::uncapped_in(&mut mina, &handle, APPROVALS_UNCAPPED).await);
    // The approvals engine's ports read the same gate.
    {
        use super::approvals::Ports;
        let seal = super::private::seal_key(&mina.db, &handle).unwrap();
        let mut client = super::connect(&mina.groups, &handle).await.unwrap();
        let place = super::owner_ops::general(&mut client).await.unwrap();
        let io = super::owner_stream::OwnerIo::new(
            &mut client,
            handle.clone(),
            seal,
            place,
            super::authority::Authority::Unknown,
        );
        let mut ports = super::owner_stream::ApprovalIo::new(io, vec![], Some(0), None);
        assert!(ports.uncapped().await);
    }

    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// The next notice of `reason` on `watch`, within a few seconds.
async fn notice(watch: &mut crate::Watch, reason: &str) -> Value {
    loop {
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), watch.next())
            .await
            .unwrap_or_else(|_| panic!("no {reason} notice"))
            .unwrap();
        if event["reason"] == reason {
            return event;
        }
    }
}

/// A library host (Android) declares on the profile, as `hello` does over
/// stdio; a watch that opted in reports both gates, and a change since the
/// Group's last opted-in watch comes as `groups.changed` reason `uncapped`.
/// A watch that did not opt in keeps its reply shape.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_library_host_declares_and_an_opted_in_watch_reports_the_gates() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut mina = Profile::open(
        root.path(),
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let listed = call(&mut mina, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let general = hex::encode(g.general);
    let plain = json!({"groupId": handle, "channelIds": [general]}).to_string();
    let opted = json!({"groupId": handle, "channelIds": [general], "uncapped": true}).to_string();
    let none = json!({"approvals": false, "botText": false});

    // Not opted in: no field. Opted in, nothing declared: both gates closed.
    let (reply, _w0) = mina.watch(&plain).await.unwrap();
    assert!(reply.get("uncapped").is_none(), "{reply}");
    let (reply, _w1) = mina.watch(&opted).await.unwrap();
    assert_eq!(reply["uncapped"], none);

    // The host declares; unknown names are dropped.
    let declared = mina.declare_abilities(&["bot-text-uncapped".into(), "later-v9".into()]);
    assert_eq!(declared, ["bot-text-uncapped"]);
    let (reply, mut w2) = mina.watch(&opted).await.unwrap();
    let bot_text = json!({"approvals": false, "botText": true});
    assert_eq!(reply["uncapped"], bot_text);
    assert_eq!(notice(&mut w2, "uncapped").await["uncapped"], bot_text);
    assert!(abilities::uncapped_in(&mut mina, &handle, BOT_TEXT_UNCAPPED).await);

    // Declaring nothing withdraws it at the next watch.
    assert!(mina.declare_abilities(&[]).is_empty());
    let (reply, mut w3) = mina.watch(&opted).await.unwrap();
    assert_eq!(reply["uncapped"], none);
    assert_eq!(notice(&mut w3, "uncapped").await["uncapped"], none);
    // Unchanged since the last opted-in watch: no notice.
    let (reply, mut w4) = mina.watch(&opted).await.unwrap();
    assert_eq!(reply["uncapped"], none);
    while let Ok(event) =
        tokio::time::timeout(std::time::Duration::from_millis(300), w4.next()).await
    {
        assert_ne!(event.unwrap()["reason"], "uncapped");
    }

    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
