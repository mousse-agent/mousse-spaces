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
async fn a_look_keeps_the_reason_it_failed() {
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
        }],
        members: vec![Member {
            id: [2; 16],
            name: "Mina".into(),
            role: "owner".into(),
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
    let out = directory(&db, "g1", d, true, false).unwrap();
    let bots = out["bots"].as_array().unwrap();
    assert_eq!(bots.len(), 2);
    assert!(bots[0].get("inactive").is_none());
    assert_eq!(bots[0]["online"], json!(false));
    assert_eq!(bots[1]["inactive"], json!(true));
    assert_eq!(bots[1]["online"], json!(false));
}

/// A database with this device's acknowledged sends, by (scope, channel, seq).
fn sends(rows: &[(&str, u8, Option<i64>)]) -> rusqlite::Connection {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE positions (scope TEXT, channel BLOB, head INTEGER);
         CREATE TABLE baselines (scope TEXT PRIMARY KEY);
         CREATE TABLE drafts (scope TEXT, client_id TEXT, channel BLOB, record BLOB, seq INTEGER);",
    )
    .unwrap();
    for (n, (scope, channel, seq)) in rows.iter().enumerate() {
        db.execute(
            "INSERT INTO drafts VALUES(?,?,?,x'00',?)",
            rusqlite::params![scope, n.to_string(), [*channel; 16], seq],
        )
        .unwrap();
    }
    db
}

fn unread(
    db: &rusqlite::Connection,
    position: Option<i64>,
    head: u64,
    floor: u64,
    max_read: Option<u64>,
) -> serde_json::Value {
    db.execute("DELETE FROM positions", []).unwrap();
    if let Some(at) = position {
        db.execute(
            "INSERT INTO positions VALUES('g1',?,?)",
            rusqlite::params![[3u8; 16], at],
        )
        .unwrap();
    }
    let c = spaces_client::ChannelSummary {
        id: [3; 16],
        name: "general".into(),
        is_general: true,
        head,
        floor,
        max_read,
    };
    super::summary(db, "g1", &c).unwrap()["unread"].clone()
}

/// Only this device's acknowledged sends after what was read are taken off,
/// once each: never one at or before the position, the shared read or the
/// floor, never one past the head, and never another Group's or channel's.
#[test]
fn unread_leaves_out_only_own_acknowledged_sends_after_the_read() {
    let db = sends(&[
        ("g1", 3, Some(3)),
        ("g1", 3, Some(5)),
        ("g1", 3, Some(7)),
        ("g1", 3, Some(8)),
        ("g1", 3, Some(11)),
        ("g1", 3, None),
        ("g2", 3, Some(9)),
        ("g1", 4, Some(9)),
    ]);
    // Read to 5, floor 7, head 10: 8 is own; 9 and 10 are not.
    assert_eq!(unread(&db, Some(5), 10, 7, None), 2);
    // Read to 2: 3, 5, 7 and 8 are own.
    assert_eq!(unread(&db, Some(2), 10, 0, None), 4);
    // The shared read counts the same as the local one.
    assert_eq!(unread(&db, Some(0), 10, 0, Some(7)), 2);
    // A receipt past the head (another server, a stale head) is not taken off.
    assert_eq!(unread(&db, Some(8), 10, 0, None), 2);
    assert_eq!(unread(&db, Some(10), 10, 0, None), 0);
    // Nothing read and nothing on the server.
    assert_eq!(unread(&db, None, 0, 0, None), 0);
}

#[test]
fn unread_never_goes_below_zero() {
    // Two rows that claim one sequence (a damaged or copied journal) count once.
    let db = sends(&[
        ("g1", 3, Some(1)),
        ("g1", 3, Some(2)),
        ("g1", 3, Some(2)),
        ("g1", 3, Some(3)),
    ]);
    assert_eq!(unread(&db, Some(0), 3, 0, None), 0);
    assert_eq!(unread(&db, Some(0), 4, 0, None), 1);
    assert_eq!(unread(&db, Some(1), 3, 0, None), 0);
    // A position past the head is not unread either.
    assert_eq!(unread(&db, Some(9), 3, 0, None), 0);
}

#[tokio::test]
async fn inactive_bot_visibility_is_negotiated_via_hello_roundtrip() {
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
    let mut older_e = e.clone();
    older_e.declare_features = false;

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

    // Revoking non-runner device leaves Helper active for both clients.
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
    let mut old_reader = older_e.open(&mina, g.group).await.unwrap();
    let old_dir = old_reader.group_directory().await.unwrap();
    assert_eq!(old_dir.bots.len(), 2);
    assert!(old_dir.bots.iter().all(|b| !b.inactive && !b.online));

    // Revoking runner device shows Helper as inactive ONLY to new clients.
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

    let mut old_reader = older_e.open(&mina, g.group).await.unwrap();
    let old_dir = old_reader.group_directory().await.unwrap();
    assert_eq!(old_dir.bots.len(), 1);
    assert_eq!(old_dir.bots[0].id, active_bot);
    assert!(!old_dir.bots[0].inactive);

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

    // Removing the owner member hides Helper from both new and old clients.
    // The prior Denied command closed the socket, so reconnect first.
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner
        .command([9; 16], Action::RemoveMember(jo_id))
        .await
        .unwrap();
    let new_dir = owner.group_directory().await.unwrap();
    assert_eq!(new_dir.bots.len(), 1);
    assert_eq!(new_dir.bots[0].id, active_bot);
    let mut old_reader = older_e.open(&mina, g.group).await.unwrap();
    let old_dir = old_reader.group_directory().await.unwrap();
    assert_eq!(old_dir.bots.len(), 1);
    assert_eq!(old_dir.bots[0].id, active_bot);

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
