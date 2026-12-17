use super::listed_directory;
use crate::DENIED;
use crate::{Enrollment, Operation, Profile};
use common::{key, serve};
use serde_json::json;
use spaces_core::{wire::Action, Command};
use spaces_store::Service;

#[path = "../../tests/common/mod.rs"]
mod common;

#[tokio::test]
async fn listing_preserves_other_connection_errors() {
    use spaces_client::Error;
    for (error, expected) in [
        (Error::Trust, "trust_failed"),
        (Error::Transport, "unavailable"),
        (Error::StorageUnavailable, "storage_unavailable"),
    ] {
        assert_eq!(
            listed_directory(Err(error)).await.unwrap_err().code(),
            expected
        );
    }
}

#[tokio::test]
async fn a_denial_after_login_only_omits_that_group() {
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let a = store.create(&owner, [1; 16], "First", "Alice").unwrap();
    let b = store.create(&key(5), [2; 16], "Second", "Bob").unwrap();
    store
        .session(a.group, &owner)
        .unwrap()
        .apply(
            [3; 16],
            1,
            Command::Admit {
                display: "Lee".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let (endpoint, stop, server) = serve(store).await;
    let mut profile = Profile::open(
        dir.path(),
        [9; 16],
        endpoint.clone(),
        vec![
            Enrollment {
                group: a.group,
                signer: Box::new(key(4)),
            },
            Enrollment {
                group: b.group,
                signer: Box::new(key(5)),
            },
        ],
    )
    .unwrap();
    let find = |id| profile.groups.iter().find(|e| e.group == id).unwrap();
    let first = find(a.group);
    let second = find(b.group);
    let session = endpoint.open_with_signer(first, a.group).await.unwrap();
    let other = endpoint.open_with_signer(second, b.group).await.unwrap();
    let mut admin = endpoint.open(&owner, a.group).await.unwrap();
    admin
        .command(
            [4; 16],
            Action::Revoke {
                member: session.member(),
                device: session.device_id(),
            },
        )
        .await
        .unwrap();

    // Both logins succeeded. Only the first directory now denies the read.
    assert_eq!(listed_directory(Ok(session)).await.unwrap(), None);
    let visible = listed_directory(Ok(other)).await.unwrap().unwrap();
    assert_eq!(visible.group_id, b.group);
    let input = json!({"groupId":first.handle}).to_string();
    let page = profile.request(Operation::List, "{}").await.unwrap();
    assert_eq!(page["groups"][0]["name"], "Second");
    if let Some(next) = page.get("next") {
        let cursor = json!({"cursor":next}).to_string();
        assert_eq!(
            profile.request(Operation::List, &cursor).await.unwrap(),
            json!({"groups":[]})
        );
    }
    assert_eq!(
        profile.request(Operation::Info, &input).await.unwrap_err(),
        DENIED
    );
    drop(admin);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn unread_and_open_start_after_the_retention_floor() {
    use spaces_core::wire::Message;
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let a = store.create(&owner, [1; 16], "First", "Alice").unwrap();
    let local = store.session(a.group, &owner).unwrap();
    let now = spaces_client::now().unwrap();
    let old = now - 3 * 86_400_000;
    for id in [10, 11] {
        let m = Message {
            group: a.group,
            channel: a.general,
            id: [id; 16],
            member: a.owner,
            author: owner.public_key(),
            created: old,
            text: "Hello".into(),
        };
        local.send(&m.signed(&owner).unwrap(), old).unwrap();
    }
    local
        .apply([2; 16], 1, Command::SetRetention { days: 1, now })
        .unwrap();
    let (endpoint, stop, server) = serve(store).await;
    let mut profile = Profile::open(
        dir.path(),
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: a.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let handle = profile.groups[0].handle.clone();
    let input = json!({"groupId":handle}).to_string();
    let info = profile.request(Operation::Info, &input).await.unwrap();
    assert_eq!(info["channels"][0]["unread"], 0);
    let open = json!({"groupId":handle,"channelId":hex::encode(a.general),"after":"0"});
    let page = profile
        .request(Operation::Open, &open.to_string())
        .await
        .unwrap();
    assert_eq!(page["head"], "2");
    assert_eq!(page["messages"], json!([]));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
