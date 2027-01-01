use super::listed_directory;
use crate::{Enrollment, Failure, Operation, Profile, DENIED, UNAVAILABLE};
use common::{key, serve};
use serde_json::json;
use spaces_core::{wire::Action, Command};
use spaces_store::Service;

#[path = "../../tests/common/mod.rs"]
mod common;

#[tokio::test]
async fn a_look_keeps_the_reason_it_failed() {
    use spaces_client::Error;
    for (error, expected) in [
        (Error::Trust, "trust_failed"),
        (Error::Transport, "unavailable"),
        // Only this device's own fault is told as one of storage.
        (Error::StorageUnavailable, "unavailable"),
        (Error::Outbox, "storage_unavailable"),
    ] {
        assert_eq!(
            listed_directory(Err(error)).await.unwrap_err().code(),
            expected
        );
    }
    // The list passes over the other Groups of a server that doesn't answer.
    // One with a fault did answer.
    assert_ne!(Failure::from(Error::StorageUnavailable), UNAVAILABLE);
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
    let mut listed = Vec::new();
    let mut input_page = "{}".to_owned();
    loop {
        let page = profile.request(Operation::List, &input_page).await.unwrap();
        listed.extend(page["groups"].as_array().unwrap().clone());
        let Some(next) = page.get("next") else { break };
        input_page = json!({ "cursor": next }).to_string();
    }
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["name"], "Second");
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
    let open = json!({"groupId":handle,"channelId":hex::encode(a.general)});
    let page = profile
        .request(Operation::Open, &open.to_string())
        .await
        .unwrap();
    assert_eq!((&page["head"], &page["floor"]), (&json!("2"), &json!("2")));
    assert_eq!(page["messages"], json!([]));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[test]
fn directory_json_omits_inactive_key_for_active_bots() {
    use super::directory;
    use spaces_client::{Bot, ChannelSummary, GroupDirectory, GroupInfo, Member};

    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE positions (scope TEXT, channel BLOB, head INTEGER);
         CREATE TABLE baselines (scope TEXT PRIMARY KEY);
         CREATE TABLE names (scope TEXT PRIMARY KEY, name TEXT);
         CREATE TABLE drafts (scope TEXT, client_id TEXT, channel BLOB, record BLOB, seq INTEGER);",
    )
    .unwrap();
    let d = GroupDirectory {
        group_id: [1; 16],
        my_member_id: [2; 16],
        role: "owner".into(),
        settings: GroupInfo {
            name: "Atlas".into(),
            revision: 3,
            retention_days: 0,
            members_can_add_channels: true,
            members_can_invite: false,
        },
        channels: vec![ChannelSummary {
            id: [3; 16],
            name: "general".into(),
            is_general: true,
            head: 0,
            floor: 0,
            max_read: None,
            unread_replies: 0,
        }],
        members: vec![Member {
            id: [2; 16],
            name: "Mina".into(),
            role: "owner".into(),
            picture: None,
        }],
        bots: vec![
            Bot {
                id: [4; 16],
                name: "Active".into(),
                owner_member_id: [2; 16],
                online: false,
                look: None,
                inactive: false,
                personal: false,
            },
            Bot {
                id: [5; 16],
                name: "Paused".into(),
                owner_member_id: [2; 16],
                online: true,
                look: None,
                inactive: true,
                personal: false,
            },
        ],
    };
    let out = directory(&db, "g1", d, true, false, &Default::default()).unwrap();
    let bots = out["bots"].as_array().unwrap();
    assert_eq!(bots.len(), 2);
    assert!(bots[0].get("inactive").is_none());
    assert_eq!(bots[0]["online"], json!(false));
    assert_eq!(bots[1]["inactive"], json!(true));
    assert_eq!(bots[1]["online"], json!(false));
}

/// A Group of Alice (key 3) and Jo (key 4), with one message of Alice's in
/// each of its `n` channels, which Jo can all read.
fn alice_wrote(store: &mut Service, n: u8) -> ([u8; 16], Vec<[u8; 16]>, [u8; 16]) {
    use spaces_core::{wire::Message, Selection};
    let alice = key(3);
    let a = store.create(&alice, [1; 16], "First", "Alice").unwrap();
    let session = store.session(a.group, &alice).unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(4).public_key(),
        admin: false,
    };
    let jo = session.apply([2; 16], 1, admit).unwrap().id;
    let mut channels = vec![a.general];
    for i in 1..n {
        let selection = Selection {
            name: format!("C{i}"),
            members: vec![a.owner, jo],
            bots: vec![],
        };
        let create = Command::Create(selection);
        channels.push(
            session
                .apply([2 + i; 16], u64::from(i) + 1, create)
                .unwrap()
                .id,
        );
    }
    let now = spaces_client::now().unwrap();
    for (i, channel) in channels.iter().enumerate() {
        let m = Message {
            group: a.group,
            channel: *channel,
            id: [100 + i as u8; 16],
            member: a.owner,
            author: alice.public_key(),
            created: now,
            text: "Hello".into(),
        };
        session.send(&m.signed(&alice).unwrap(), now).unwrap();
    }
    (a.group, channels, jo)
}

fn as_jo(dir: &std::path::Path, endpoint: &spaces_client::Endpoint, group: [u8; 16]) -> Profile {
    #[cfg(unix)]
    common::protect(dir, 0o700);
    Profile::open(
        dir,
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group,
            signer: Box::new(key(4)),
        }],
    )
    .unwrap()
}

/// Jo is removed between the directory read and the count: the count is
/// refused, a fresh login confirms it, and the answer is `access_denied`
/// like a refused directory read, never a count of this device's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_lost_before_the_count_is_denied_not_counted() {
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let (group, _, jo) = alice_wrote(&mut store, 1);
    let (endpoint, stop, server) = serve(store).await;
    let profile = as_jo(dir.path(), &endpoint, group);
    let entry = &profile.groups[0];
    let mut client = endpoint.open_with_signer(entry, group).await.unwrap();
    let channels = client.channel_list(None, 24).await.unwrap().items;
    let local = super::unread::Local::read(&profile.db, &entry.handle).unwrap();
    // While Jo is a member the server counts Alice's message.
    let counts = super::unread::ask(&mut client, &local, &channels)
        .await
        .unwrap();
    assert_eq!(counts.values().copied().collect::<Vec<_>>(), [1]);
    let alice_key = key(3);
    let mut alice = endpoint.open(&alice_key, group).await.unwrap();
    alice
        .command([9; 16], Action::RemoveMember(jo))
        .await
        .unwrap();
    let asked = super::unread::ask(&mut client, &local, &channels).await;
    assert_eq!(asked.unwrap_err(), DENIED);
    drop((client, alice));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_bot_without_its_runner_shows_as_inactive_until_its_owner_leaves() {
    use spaces_core::Selection;

    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mina = key(3);
    let jo = key(4);
    let jo_laptop = key(5);
    let active_bot_key = key(6);
    let helper_bot_key = key(7);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let seed = store.session(g.group, &mina).unwrap();
    let jo_id = seed
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                admin: false,
                key: jo.public_key(),
            },
        )
        .unwrap()
        .id;
    let active_bot = seed
        .apply(
            [3; 16],
            2,
            Command::RegisterBot {
                name: "Active".into(),
                key: active_bot_key.public_key(),
            },
        )
        .unwrap()
        .id;
    let jo_seed = store.session(g.group, &jo).unwrap();
    let helper_bot = jo_seed
        .apply(
            [4; 16],
            3,
            Command::RegisterBot {
                name: "Helper".into(),
                key: helper_bot_key.public_key(),
            },
        )
        .unwrap()
        .id;
    let jo_runner_id = jo_seed.view().unwrap().people.unwrap().device;
    let (e, stop, server) = serve(store).await;

    let mut profile = Profile::open(
        dir.path(),
        [9; 16],
        e.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let handle = profile.groups[0].handle.clone();
    let info_input = json!({"groupId": handle}).to_string();

    let mut jo_client = e.open(&jo, g.group).await.unwrap();
    let req = e.add_device(&jo_laptop, g.group, jo_id).await.unwrap();
    let laptop_id = jo_client
        .command(
            [5; 16],
            Action::ApproveDevice {
                request: req.id,
                applicant: jo_laptop.public_key(),
            },
        )
        .await
        .unwrap()
        .unwrap();

    // Revoking non-runner device leaves Helper active.
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner
        .command(
            [6; 16],
            Action::Revoke {
                member: jo_id,
                device: laptop_id,
            },
        )
        .await
        .unwrap();
    let new_dir = owner.group_directory().await.unwrap();
    assert_eq!(new_dir.bots.len(), 2);
    assert!(new_dir.bots.iter().all(|b| !b.inactive && !b.online));

    // Revoking runner device shows Helper as inactive.
    owner
        .command(
            [7; 16],
            Action::Revoke {
                member: jo_id,
                device: jo_runner_id,
            },
        )
        .await
        .unwrap();
    let info = profile.request(Operation::Info, &info_input).await.unwrap();
    let bots = info["bots"].as_array().unwrap();
    assert_eq!(bots.len(), 2);
    let helper_json = bots
        .iter()
        .find(|b| b["botId"] == json!(hex::encode(helper_bot)))
        .unwrap();
    assert_eq!(helper_json["inactive"], json!(true));
    assert_eq!(helper_json["online"], json!(false));
    let active_json = bots
        .iter()
        .find(|b| b["botId"] == json!(hex::encode(active_bot)))
        .unwrap();
    assert!(active_json.get("inactive").is_none());
    assert_eq!(active_json["online"], json!(false));

    // Channel add of inactive bot is still refused.
    assert_eq!(
        owner
            .command(
                [8; 16],
                Action::CreateChannel(Selection {
                    name: "Ops".into(),
                    members: vec![g.owner],
                    bots: vec![helper_bot],
                }),
            )
            .await,
        Err(spaces_client::Error::Denied)
    );

    // Removing the owner member hides Helper.
    // The prior Denied command closed the socket, so reconnect first.
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner
        .command([9; 16], Action::RemoveMember(jo_id))
        .await
        .unwrap();
    let new_dir = owner.group_directory().await.unwrap();
    assert_eq!(new_dir.bots.len(), 1);
    assert_eq!(new_dir.bots[0].id, active_bot);

    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// A committed request change reaches the Group's watch as a bare notice. The
/// stdio layer adds the `watchId` to every `groups.changed`. A real commit needs
/// a server with private conversations and a keeper, which these tests don't
/// run, so this fires the hook the commit path calls after its append.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_committed_request_change_reaches_the_watch() {
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let owner = key(3);
    let a = store.create(&owner, [1; 16], "First", "Alice").unwrap();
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
    let input = json!({"groupId":handle,"channelIds":[hex::encode(a.general)]});
    let (_, mut watch) = profile.watch(&input.to_string()).await.unwrap();
    // Another Group's change is not this watch's.
    super::owner_ops::requests_changed("another-group");
    super::owner_ops::requests_changed(&handle);
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), watch.next())
        .await
        .expect("the notice arrives")
        .unwrap();
    assert_eq!(
        event,
        json!({"ev":"groups.changed","reason":"permissions","what":"requests","groupId":handle})
    );
    drop(watch);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// D6: this device's drafts are local copies of what it wrote. They are
/// saved and read with no watch at all and stay readable while the server
/// is gone; an owner change seen here locks them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_drafts_stay_through_an_outage_and_lock_on_an_owner_change() {
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let a = store.create(&key(3), [1; 16], "First", "Alice").unwrap();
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
    let channel = hex::encode(a.general);
    let edit = json!({"groupId":handle,"channelId":channel,"opId":hex::encode([5u8;16]),
        "replaces":null,"draft":{"locked":true,"text":"later","mentions":[],
        "memberIds":[],"botIds":[],"audienceVersion":1}});
    let saved = profile
        .request(Operation::PrivateDraftsSave, &edit.to_string())
        .await
        .unwrap();
    assert_eq!(saved["edits"].as_array().unwrap().len(), 1);

    // The server is gone: an outage. The local copy is still there.
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    let list = json!({"groupId":handle,"channelId":channel}).to_string();
    let read = profile
        .request(Operation::PrivateDraftsList, &list)
        .await
        .unwrap();
    assert_eq!(read["edits"], saved["edits"]);
    assert_eq!(read["sync"], "this_device");

    // An owner change seen on this device locks them; they are not deleted.
    profile
        .db
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS genesis_fence (scope TEXT PRIMARY KEY,
               verified INTEGER NOT NULL, owner_changed INTEGER NOT NULL) STRICT;
             INSERT INTO genesis_fence VALUES('{handle}',1,1);"
        ))
        .unwrap();
    assert_eq!(
        profile.request(Operation::PrivateDraftsList, &list).await,
        Err(crate::Failure("owner_changed"))
    );
    let kept: i64 = profile
        .db
        .query_row("SELECT count(*) FROM private_drafts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, 1);
}
