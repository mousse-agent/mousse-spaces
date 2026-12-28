//! A member's device shows an add-device link; a new device with the server
//! but not the Group previews it, applies, is approved through the desktop's
//! `groups.devices` path and is added. Repeats, expiry and removal hold.
mod common;

use common::{key, lan_ip, serve, serve_lan};
use mousse_spaces_client::{Enrollment, Operation, Profile};
use serde_json::{json, Value};
use spaces_client::locator::{Context, Format, Locator};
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

/// The same link with another expiry, as if it had been shown `ago` ms ago.
fn shown_earlier(link: &str, ago: u64) -> String {
    let Locator::AddDevice {
        connection,
        group,
        member,
        ..
    } = Locator::parse(link, now(), Context::Remote).unwrap()
    else {
        panic!("not an add-device link")
    };
    let then = now() - ago;
    Locator::AddDevice {
        connection,
        group,
        member,
        expires: then + 1_000,
    }
    .encode(Format::AppUri, then, Context::Remote)
    .unwrap()
    .as_str()
    .to_owned()
}

fn open(
    root: &Path,
    id: u8,
    e: &mousse_spaces_client::Endpoint,
    enrolled: Vec<Enrollment>,
) -> Profile {
    // A profile folder only its owner may enter, as the profile requires.
    #[cfg(unix)]
    common::protect(root, 0o700);
    Profile::open(root, [id; 16], e.clone(), enrolled).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_adds_itself_to_its_member_from_a_link() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (desk, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut desktop = open(
        desk.path(),
        1,
        &e,
        vec![Enrollment {
            group: atlas.group,
            signer: Box::new(key(3)),
        }],
    );
    let handle = call(&mut desktop, Operation::List, json!({}))
        .await
        .unwrap()["groups"][0]["groupId"]
        .clone();

    // The link names the server, Group and member, for five minutes.
    let before = now();
    let link = call(
        &mut desktop,
        Operation::Devices,
        json!({"action":"link","groupId":handle}),
    )
    .await
    .unwrap();
    assert_eq!(link["groupId"], handle);
    let locator = link["locator"].as_str().unwrap().to_owned();
    assert!(locator.starts_with("mousse://spaces/device#msd2_"));
    let expires = link["expires"].as_u64().unwrap();
    assert!((before + 299_000..=now() + 300_000).contains(&expires));
    // Not a Group this profile holds.
    assert_eq!(
        call(
            &mut desktop,
            Operation::Devices,
            json!({"action":"link","groupId":"00".repeat(16)}),
        )
        .await,
        Err("access_denied")
    );

    // A phone with the server but not the Group.
    let mut phone = open(phone_dir.path(), 2, &e, vec![]);
    let preview = call(
        &mut phone,
        Operation::JoinPreview,
        json!({"locator":locator}),
    )
    .await
    .unwrap();
    assert_eq!(preview["kind"], "device");
    assert_eq!(preview["trust"], "known");
    assert_eq!(preview["host"], format!("https://{}", e.address));
    assert_eq!(preview["expires"], expires);
    assert_eq!(preview["fingerprint"].as_str().unwrap().len(), 64);
    // A device link is not an invitation.
    assert_eq!(
        call(
            &mut phone,
            Operation::Join,
            json!({"operationId":"j","locator":locator,"displayName":"Mina"}),
        )
        .await,
        Err("unsupported")
    );

    let add = json!({"action":"add","operationId":"phone-1","locator":locator});
    let pending = call(&mut phone, Operation::Devices, add.clone())
        .await
        .unwrap();
    assert_eq!(pending["operationId"], "phone-1");
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["comparison"].as_str().unwrap().len(), 12);
    // The same call while it waits: the same request, not a new one.
    assert_eq!(
        call(&mut phone, Operation::Devices, add.clone())
            .await
            .unwrap(),
        pending
    );
    // The same operation for another request conflicts.
    let other = json!({"action":"add","operationId":"phone-1",
        "group":hex::encode(atlas.group),"memberId":"11".repeat(16)});
    assert_eq!(
        call(&mut phone, Operation::Devices, other).await,
        Err("id_conflict")
    );
    // Both forms at once, or neither, are refused.
    assert_eq!(
        call(
            &mut phone,
            Operation::Devices,
            json!({"action":"add","operationId":"x","locator":locator,
                "group":hex::encode(atlas.group),"memberId":"11".repeat(16)}),
        )
        .await,
        Err("invalid_request")
    );
    assert_eq!(
        call(
            &mut phone,
            Operation::Devices,
            json!({"action":"add","operationId":"x"})
        )
        .await,
        Err("invalid_request")
    );

    // The desktop approves the request whose code matches, as GroupDevices does.
    let listed = call(
        &mut desktop,
        Operation::Devices,
        json!({"action":"list","groupId":handle}),
    )
    .await
    .unwrap();
    let request = &listed["requests"][0];
    assert_eq!(request["requestId"], pending["requestId"]);
    assert_eq!(request["comparison"], pending["comparison"]);
    let info = call(&mut desktop, Operation::Info, json!({"groupId":handle}))
        .await
        .unwrap();
    let approved = call(
        &mut desktop,
        Operation::Devices,
        json!({"action":"approve","groupId":handle,"opId":"approve-1",
            "expectedRevision":info["revision"],"requestId":request["requestId"]}),
    )
    .await
    .unwrap();
    let device = approved["deviceId"].clone();

    // The same call finishes it: the phone is Mina's device, not a new member.
    let added = call(&mut phone, Operation::Devices, add.clone())
        .await
        .unwrap();
    assert_eq!(added["operationId"], "phone-1");
    assert_eq!(added["state"], "added");
    let on_phone = added["groupId"].clone();
    assert_eq!(
        call(&mut phone, Operation::Devices, add.clone())
            .await
            .unwrap(),
        added
    );
    let mine = call(
        &mut phone,
        Operation::Devices,
        json!({"action":"list","groupId":on_phone}),
    )
    .await
    .unwrap();
    assert_eq!(mine["memberId"], listed["memberId"]);
    assert_eq!(mine["devices"].as_array().unwrap().len(), 2);
    // Already there: a second operation with the link adds nothing.
    assert_eq!(
        call(
            &mut phone,
            Operation::Devices,
            json!({"action":"add","operationId":"phone-2","locator":locator}),
        )
        .await,
        Err("existing")
    );
    // The new device can show a link of its own.
    assert_eq!(
        call(
            &mut phone,
            Operation::Devices,
            json!({"action":"link","groupId":on_phone}),
        )
        .await
        .unwrap()["groupId"],
        on_phone
    );

    // Removed, it stays out, also through the same operation.
    let info = call(&mut desktop, Operation::Info, json!({"groupId":handle}))
        .await
        .unwrap();
    call(
        &mut desktop,
        Operation::Devices,
        json!({"action":"revoke","groupId":handle,"opId":"revoke-1",
            "expectedRevision":info["revision"],"deviceId":device}),
    )
    .await
    .unwrap();
    assert_eq!(
        call(&mut phone, Operation::Info, json!({"groupId":on_phone})).await,
        Err("access_denied")
    );
    assert_eq!(
        call(&mut phone, Operation::Devices, add).await,
        Err("access_denied")
    );

    let _ = stop.send(());
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_or_foreign_device_link_adds_nothing() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let (e, stop, task) = serve_lan(store, ip).await;
    let (desk, phone_dir, far) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut desktop = open(
        desk.path(),
        1,
        &e,
        vec![Enrollment {
            group: atlas.group,
            signer: Box::new(key(3)),
        }],
    );
    let handle = call(&mut desktop, Operation::List, json!({}))
        .await
        .unwrap()["groups"][0]["groupId"]
        .clone();
    let link = call(
        &mut desktop,
        Operation::Devices,
        json!({"action":"link","groupId":handle}),
    )
    .await
    .unwrap();
    let locator = link["locator"].as_str().unwrap().to_owned();

    // Expired: no preview, no application, and nothing journaled.
    let stale = shown_earlier(&locator, 400_000);
    let mut phone = open(phone_dir.path(), 2, &e, vec![]);
    assert_eq!(
        call(&mut phone, Operation::JoinPreview, json!({"locator":stale})).await,
        Err("expired")
    );
    let add = |link: &str| json!({"action":"add","operationId":"phone-1","locator":link});
    assert_eq!(
        call(&mut phone, Operation::Devices, add(&stale)).await,
        Err("expired")
    );
    // The operation is still free for a fresh link.
    assert_eq!(
        call(&mut phone, Operation::Devices, add(&locator))
            .await
            .unwrap()["state"],
        "pending"
    );
    // A pending request outlives its link: the same call goes on.
    assert_eq!(
        call(&mut phone, Operation::Devices, add(&locator))
            .await
            .unwrap()["state"],
        "pending"
    );

    // A profile without that server trusts nothing in the link.
    let other_store = tempfile::tempdir().unwrap();
    let (elsewhere, stop2, task2) = serve(Service::open(other_store.path()).unwrap()).await;
    let mut stranger = open(far.path(), 3, &elsewhere, vec![]);
    // Its one server has the link's key at another address: changed.
    assert_eq!(
        call(
            &mut stranger,
            Operation::JoinPreview,
            json!({"locator":locator})
        )
        .await
        .unwrap()["trust"],
        "changed"
    );
    assert_eq!(
        call(&mut stranger, Operation::Devices, add(&locator)).await,
        Err("trust_failed")
    );

    for (s, t) in [(stop, task), (stop2, task2)] {
        let _ = s.send(());
        let _ = t.await;
    }
}
