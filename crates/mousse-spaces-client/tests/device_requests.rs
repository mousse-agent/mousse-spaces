//! More new devices wait than one page lists: `groups.devices` pages the
//! waiting requests for a caller that asks, and approving one past the
//! first page works through the same desktop path.
mod common;

use common::{key, serve};
use mousse_spaces_client::{Enrollment, Operation, Profile};
use serde_json::{json, Value};
use spaces_core::{
    wire::{Challenge, Frame, Login, Proof},
    Id,
};
use spaces_store::{Service, SoftwareKey};

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

fn applicant(n: u16) -> SoftwareKey {
    let mut secret = [9; 32];
    secret[..2].copy_from_slice(&(n + 1).to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}

/// A new key's proof that it asks to be `member`'s device in `group`.
fn add_device(group: Id, key: &SoftwareKey, member: Id) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let login = Login::AddDevice { member };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [4; 16],
        group: Some(group),
        body: login.body(&challenge, Some(group), [4; 16], key),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

fn ids(page: &Value) -> Vec<String> {
    page["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["requestId"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hundredth_waiting_device_is_listed_and_approved() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let atlas = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    // 100 new keys ask to be Mina's devices: past the 64 one page lists.
    let now = spaces_client::now().unwrap();
    for n in 0..100 {
        let proof = add_device(atlas.group, &applicant(n), atlas.owner);
        store.request_device(&proof, now).unwrap();
    }
    let (e, stop, task) = serve(store).await;
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut desktop = Profile::open(
        root.path(),
        [1; 16],
        e.clone(),
        vec![Enrollment {
            group: atlas.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let handle = call(&mut desktop, Operation::List, json!({}))
        .await
        .unwrap()["groups"][0]["groupId"]
        .clone();

    // A caller that doesn't page requests sees no new field.
    let plain = call(
        &mut desktop,
        Operation::Devices,
        json!({"action":"list","groupId":handle}),
    )
    .await
    .unwrap();
    assert!(plain.get("requestsNext").is_none());

    // Paged: every waiting request, each once, then no cursor.
    let mut all = Vec::new();
    let mut input = json!({"action":"list","groupId":handle,"pageRequests":true});
    loop {
        let page = call(&mut desktop, Operation::Devices, input.clone())
            .await
            .unwrap();
        all.extend(ids(&page));
        match page["requestsNext"].as_str() {
            Some(next) => input["requestsCursor"] = json!(next),
            None => break,
        }
    }
    let mut unique = all.clone();
    unique.sort();
    unique.dedup();
    assert_eq!((all.len(), unique.len()), (100, 100));
    assert!(!ids(&plain).contains(&all[99]));

    // The 100th, never on the first page, is approved.
    let info = call(&mut desktop, Operation::Info, json!({"groupId":handle}))
        .await
        .unwrap();
    let approved = call(
        &mut desktop,
        Operation::Devices,
        json!({"action":"approve","groupId":handle,"opId":"approve-100",
            "expectedRevision":info["revision"],"requestId":all[99]}),
    )
    .await
    .unwrap();
    assert!(approved["deviceId"].is_string(), "{approved}");
    // A request that isn't waiting is still refused.
    let info = call(&mut desktop, Operation::Info, json!({"groupId":handle}))
        .await
        .unwrap();
    assert_eq!(
        call(
            &mut desktop,
            Operation::Devices,
            json!({"action":"approve","groupId":handle,"opId":"approve-x",
                "expectedRevision":info["revision"],"requestId":"ab".repeat(16)}),
        )
        .await,
        Err("access_denied")
    );
    drop(desktop);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
