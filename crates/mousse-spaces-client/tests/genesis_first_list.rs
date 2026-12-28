//! A Group made with the server's own tool, members and all, gets its
//! signed genesis, with local authority, from its owner's first list; a
//! member's list never sends one.
mod common;

use common::{key, Loopback};
use mousse_spaces_client::{Enrollment, Id, Operation, Profile};
use serde_json::{json, Value};
use spaces_core::{wire::genesis::Authority, Command};
use spaces_store::Service;

fn folder() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    root
}

async fn listed(p: &mut Profile) -> Vec<Value> {
    let (mut rows, mut input) = (Vec::new(), json!({}));
    loop {
        let page = p
            .request(Operation::List, &input.to_string())
            .await
            .unwrap();
        rows.extend(page["groups"].as_array().unwrap().iter().cloned());
        let Some(next) = page.get("next") else {
            return rows;
        };
        input = json!({ "cursor": next });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_made_group_gets_a_local_genesis_from_its_owners_first_list() {
    let data = folder();
    // As `data mina.key create …` and `apply … member` do, before serving.
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    store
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
        .unwrap();
    drop(store);
    let cert = Loopback::new();
    let (endpoint, stop, task) = cert
        .serve(
            "127.0.0.1:0".parse().unwrap(),
            Service::open(data.path()).unwrap(),
            key(2).public_key(),
        )
        .await;
    let held = || async {
        let mina = key(3);
        let mut direct = endpoint.open(&mina, g.group).await.unwrap();
        direct.genesis_status().await.unwrap()
    };
    assert!(held().await.is_none());

    // A member's list: no genesis.
    let jo_root = folder();
    let enrolled = |n: u8| {
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(n)),
        }]
    };
    const JO: Id = [8; 16];
    let mut jo = Profile::open(jo_root.path(), JO, endpoint.clone(), enrolled(4)).unwrap();
    assert_eq!(listed(&mut jo).await.len(), 1);
    assert!(held().await.is_none(), "a member never sends one");

    // The owner's first list: signed by the creating device, local.
    let mina_root = folder();
    const MINA: Id = [7; 16];
    let mut mina = Profile::open(mina_root.path(), MINA, endpoint.clone(), enrolled(3)).unwrap();
    assert_eq!(listed(&mut mina).await.len(), 1);
    let status = held().await.expect("the owner's list sent its genesis");
    assert_eq!(status.record.authority(), Authority::Local);
    assert_eq!(status.record.owner_device, key(3).public_key());
    assert!(!status.owner_changed);
    // Listed again: the same record, nothing else sent.
    listed(&mut mina).await;
    assert_eq!(held().await.unwrap().record, status.record);

    stop.send(()).ok();
    task.await.ok();
}
