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
    let counts = super::unread::ask(&mut client, entry, Some(&local), &channels)
        .await
        .unwrap();
    assert_eq!(counts.values().copied().collect::<Vec<_>>(), vec![1]);
    let alice_key = key(3);
    let mut alice = endpoint.open(&alice_key, group).await.unwrap();
    alice
        .command([9; 16], Action::RemoveMember(jo))
        .await
        .unwrap();
    let asked = super::unread::ask(&mut client, entry, Some(&local), &channels).await;
    assert_eq!(asked.unwrap_err(), DENIED);
    drop((client, alice));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// The connection is lost at the second of three batches: the first count
/// stays, a fresh login finds Jo still a member, and the other channels
/// keep this device's own count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_lost_at_the_second_batch_keeps_the_first_count() {
    let Some(ip) = common::lan_ip() else {
        eprintln!("skipped: no non-loopback interface");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let (group, _, _) = alice_wrote(&mut store, 3);
    let (endpoint, stop, server, relay) = common::serve_lan_relayed(store, ip).await;
    let profile = as_jo(dir.path(), &endpoint, group);
    let entry = &profile.groups[0];
    let mut client = endpoint.open_with_signer(entry, group).await.unwrap();
    let channels = client.channel_list(None, 24).await.unwrap().items;
    assert_eq!(channels.len(), 3);
    let local = super::unread::Local::read(&profile.db, &entry.handle).unwrap();
    // After the login and the channel page, the second batch's answer is
    // held past the client's ten-second wait.
    relay.hold(common::Relay::REPLY + 3, std::time::Duration::from_secs(15));
    let counts = super::unread::ask_in(&mut client, entry, Some(&local), &channels, 1)
        .await
        .unwrap();
    relay.held();
    assert_eq!(counts.len(), 1, "{counts:?}");
    assert_eq!(counts.get(&channels[0].id), Some(&1));
    drop(client);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// `groups.channels.info`'s unread count for the profile's first Group.
async fn channel_unread(p: &mut Profile, channel: &str) -> serde_json::Value {
    let handle = p.groups[0].handle.clone();
    let input = json!({"groupId":handle,"channelId":channel}).to_string();
    let info = p.request(Operation::ChannelInfo, &input).await.unwrap();
    info["unread"].clone()
}

/// Without `channel.unread` a device knows only its own sends: those are not
/// unread, but its member's sends from another device are. With it, neither is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_server_count_only_this_devices_sends_are_left_out() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = store.create(&key(3), [1; 16], "First", "Alice").unwrap();
    let (endpoint, stop, server) = serve(store).await;
    let request = endpoint
        .add_device(&key(6), a.group, a.owner)
        .await
        .unwrap();
    let alice_key = key(3);
    let mut alice = endpoint.open(&alice_key, a.group).await.unwrap();
    alice
        .command(
            [7; 16],
            Action::ApproveDevice {
                request: request.id,
                applicant: request.applicant,
            },
        )
        .await
        .unwrap();
    drop(alice);
    let mut older = endpoint.clone();
    older.declare_features = false;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let open = |n: usize, e: &spaces_client::Endpoint, signer: u8| {
        #[cfg(unix)]
        common::protect(dirs[n].path(), 0o700);
        Profile::open(
            dirs[n].path(),
            [n as u8 + 1; 16],
            e.clone(),
            vec![Enrollment {
                group: a.group,
                signer: Box::new(key(signer)),
            }],
        )
        .unwrap()
    };
    let mut desk = open(0, &older, 3);
    let mut laptop = open(1, &older, 6);
    let mut current = open(2, &endpoint, 6);
    let channel = hex::encode(a.general);
    for p in [&mut desk, &mut laptop, &mut current] {
        assert_eq!(channel_unread(p, &channel).await, 0);
    }
    let handle = desk.groups[0].handle.clone();
    let send = json!({"groupId":handle,"channelId":channel,"clientMessageId":"desk-1",
        "text":"Hello","mentions":[]});
    desk.request(Operation::Send, &send.to_string())
        .await
        .unwrap();
    assert_eq!(channel_unread(&mut desk, &channel).await, 0);
    assert_eq!(channel_unread(&mut laptop, &channel).await, 1);
    assert_eq!(channel_unread(&mut current, &channel).await, 0);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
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
    super::summary(db, "g1", &c, None).unwrap()["unread"].clone()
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

/// One Group of Mina's (key 3) on a fresh server, opened by a profile.
/// `older` acts as a client that never hears `reactions-v1` echoed.
async fn reaction_group(
    older: bool,
) -> (
    tempfile::TempDir,
    tempfile::TempDir,
    Profile,
    spaces_client::Endpoint,
    spaces_store::Created,
    common::Running,
) {
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let a = store.create(&key(3), [1; 16], "First", "Mina").unwrap();
    let running = serve(store).await;
    let mut endpoint = running.0.clone();
    endpoint.declare_features = !older;
    let profile = Profile::open(
        dir.path(),
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: a.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    (root, dir, profile, endpoint, a, running)
}

/// The next notice of `reason`, skipping any other.
async fn notice(watch: &mut super::Watch, reason: &str) -> serde_json::Value {
    loop {
        let event = tokio::time::timeout(std::time::Duration::from_secs(10), watch.next())
            .await
            .expect("a notice arrives")
            .unwrap();
        if event["reason"] == reason {
            return event;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reactions_are_offered_written_read_and_told_to_watches_that_opted_in() {
    let (_root, _dir, mut profile, endpoint, a, running) = reaction_group(false).await;
    let (endpoint_ok, stop, server) = running;
    drop(endpoint_ok);
    let handle = profile.groups[0].handle.clone();
    let general = hex::encode(a.general);
    let features = profile
        .request(Operation::Features, &json!({"groupId":handle}).to_string())
        .await
        .unwrap();
    let methods = features["methods"].as_array().unwrap();
    assert!(methods.contains(&json!("groups.reactions")));
    assert!(methods.contains(&json!("groups.react")));

    let watch_input = |reactions: bool| {
        json!({"groupId":handle,"channelIds":[general],"reactions":reactions}).to_string()
    };
    let (_, mut told) = profile.watch(&watch_input(true)).await.unwrap();
    let (_, mut quiet) = profile.watch(&watch_input(false)).await.unwrap();

    let mina_key = key(3);
    let mut mina = endpoint.open(&mina_key, a.group).await.unwrap();
    let draft = mina.prepare(a.general, "Hej").unwrap();
    let message = hex::encode(draft.id());
    mina.transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    let react = |emoji: serde_json::Value| {
        json!({"groupId":handle,"channelId":general,"messageId":message,"emoji":emoji}).to_string()
    };
    let written = profile
        .request(Operation::React, &react(json!("👍")))
        .await
        .unwrap();
    let owner = hex::encode(a.owner);
    assert_eq!(written["version"], "1");
    assert_eq!(
        written["reactions"],
        json!([{"emoji":"👍","memberIds":[owner]}])
    );
    let event = notice(&mut told, "reaction").await;
    assert_eq!(
        event,
        json!({"ev":"groups.changed","groupId":handle,"channelId":general,
            "reason":"reaction","messageId":message,"version":"1"})
    );
    // The watch that did not opt in hears the message, never the reaction.
    notice(&mut quiet, "message").await;
    while let Ok(event) =
        tokio::time::timeout(std::time::Duration::from_millis(300), quiet.next()).await
    {
        assert_ne!(event.unwrap()["reason"], "reaction");
    }

    // Removing is a change; reading returns only messages that exist.
    let removed = profile
        .request(Operation::React, &react(json!(null)))
        .await
        .unwrap();
    assert_eq!(
        (removed["version"].clone(), removed["reactions"].clone()),
        (json!("2"), json!([]))
    );
    let missing = hex::encode([7u8; 16]);
    let read = |ids: serde_json::Value| {
        json!({"groupId":handle,"channelId":general,"messageIds":ids}).to_string()
    };
    let got = profile
        .request(Operation::Reactions, &read(json!([missing, message])))
        .await
        .unwrap();
    assert_eq!(
        got["messages"],
        json!([{"messageId":message,"version":"2","reactions":[]}])
    );

    // Refusals.
    let gone = json!({"groupId":handle,"channelId":general,"messageId":missing,"emoji":"👍"});
    let code = |r: crate::Result<serde_json::Value>| r.unwrap_err().code();
    assert_eq!(
        code(profile.request(Operation::React, &gone.to_string()).await),
        "gone"
    );
    for bad in [json!("ok"), json!("👍👍"), json!(""), json!(5)] {
        assert_eq!(
            code(profile.request(Operation::React, &react(bad)).await),
            "invalid_request"
        );
    }
    let no_emoji = json!({"groupId":handle,"channelId":general,"messageId":message});
    assert_eq!(
        code(
            profile
                .request(Operation::React, &no_emoji.to_string())
                .await
        ),
        "invalid_request"
    );
    let many: Vec<String> = (0..65u8).map(|n| hex::encode([n; 16])).collect();
    for ids in [json!([]), json!(many), json!([message, message])] {
        assert_eq!(
            code(profile.request(Operation::Reactions, &read(ids)).await),
            "invalid_request"
        );
    }
    drop((told, quiet, mina));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_reactions_answers_update_required() {
    let (_root, _dir, mut profile, _endpoint, a, running) = reaction_group(true).await;
    let (_, stop, server) = running;
    let handle = profile.groups[0].handle.clone();
    let general = hex::encode(a.general);
    let features = profile
        .request(Operation::Features, &json!({"groupId":handle}).to_string())
        .await
        .unwrap();
    let methods = features["methods"].as_array().unwrap();
    assert!(!methods.contains(&json!("groups.reactions")));
    assert!(!methods.contains(&json!("groups.react")));
    let message = hex::encode([7u8; 16]);
    let read = json!({"groupId":handle,"channelId":general,"messageIds":[message]});
    let write = json!({"groupId":handle,"channelId":general,"messageId":message,"emoji":"👍"});
    for (op, input) in [(Operation::Reactions, read), (Operation::React, write)] {
        assert_eq!(
            profile
                .request(op, &input.to_string())
                .await
                .unwrap_err()
                .code(),
            "update_required"
        );
    }
    // A watch may still opt in; it is simply never told.
    let input = json!({"groupId":handle,"channelIds":[general],"reactions":true});
    profile.watch(&input.to_string()).await.unwrap();
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// More people than one frame holds react to one message: reading it and
/// reacting to it both give it back whole, paged under one bridge call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_with_more_reactors_than_one_frame_comes_back_whole() {
    const PEOPLE: u32 = 20_000;
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(dir.path(), 0o700);
    let mut store = Service::open(root.path()).unwrap();
    let a = store.create(&key(3), [1; 16], "First", "Mina").unwrap();
    let message = [10u8; 16];
    {
        let mina = store.session(a.group, &key(3)).unwrap();
        let raw = spaces_core::wire::Message {
            group: a.group,
            channel: a.general,
            member: a.owner,
            author: key(3).public_key(),
            id: message,
            created: spaces_client::now().unwrap(),
            text: "Hej".into(),
        }
        .signed(&key(3))
        .unwrap();
        let now = spaces_client::now().unwrap();
        mina.send(&raw, now).unwrap();
        // Creates the reaction tables; the rest are written directly.
        mina.react(a.general, message, Some("🎉"), now).unwrap();
    }
    drop(store);
    let file = root
        .path()
        .join("spaces")
        .join(hex::encode(a.group))
        .join("space.sqlite");
    let mut db = rusqlite::Connection::open(file).unwrap();
    let tx = db.transaction().unwrap();
    for n in 0..PEOPLE {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id[15] = 0xaa;
        tx.execute(
            "INSERT INTO members(id,display,role,active) VALUES(?,'P','member',1)",
            [id],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO reactions VALUES(?,?,'👍',1)",
            rusqlite::params![message, id],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    drop(db);

    let (endpoint, stop, server) = serve(Service::open(root.path()).unwrap()).await;
    let mut profile = Profile::open(
        dir.path(),
        [9; 16],
        endpoint,
        vec![Enrollment {
            group: a.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let handle = profile.groups[0].handle.clone();
    let general = hex::encode(a.general);
    let read = json!({"groupId":handle,"channelId":general,"messageIds":[hex::encode(message)]});
    let got = profile
        .request(Operation::Reactions, &read.to_string())
        .await
        .unwrap();
    let reactions = &got["messages"][0]["reactions"];
    assert_eq!(reactions[0]["emoji"], "🎉");
    assert_eq!(reactions[1]["emoji"], "👍");
    let thumbs = reactions[1]["memberIds"].as_array().unwrap();
    assert_eq!(thumbs.len(), PEOPLE as usize);
    let distinct: std::collections::HashSet<_> = thumbs.iter().collect();
    assert_eq!(distinct.len(), PEOPLE as usize);

    // A write whose reply would not fit one frame is read back by pages.
    let write = json!({"groupId":handle,"channelId":general,
        "messageId":hex::encode(message),"emoji":"👍"});
    let written = profile
        .request(Operation::React, &write.to_string())
        .await
        .unwrap();
    assert_eq!(written["version"], "2");
    let all = written["reactions"].as_array().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(
        all[0]["memberIds"].as_array().unwrap().len(),
        PEOPLE as usize + 1
    );
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// The two watch opt-ins stay apart: a watch with neither gets today's reply
/// and events, `reactions` adds only reaction notices, `limits` adds only the
/// reply's `limits`, and both together give both, each nothing of the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reactions_and_limits_opt_ins_each_add_only_their_own() {
    let (_root, _dir, mut profile, endpoint, a, running) = reaction_group(false).await;
    let (_, stop, server) = running;
    let handle = profile.groups[0].handle.clone();
    let general = hex::encode(a.general);
    let input = |reactions: bool, limits: bool| {
        let mut input = json!({"groupId":handle,"channelIds":[general]});
        if reactions {
            input["reactions"] = json!(true);
        }
        if limits {
            input["limits"] = json!(true);
        }
        input.to_string()
    };
    let keys = |reply: &serde_json::Value| {
        let mut keys: Vec<String> = reply.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let (neither_reply, mut neither) = profile.watch(&input(false, false)).await.unwrap();
    let (reactions_reply, mut reactions) = profile.watch(&input(true, false)).await.unwrap();
    let (limits_reply, mut limits) = profile.watch(&input(false, true)).await.unwrap();
    let (both_reply, mut both) = profile.watch(&input(true, true)).await.unwrap();

    // Replies: only `limits` adds a field.
    assert!(neither_reply.get("limits").is_none());
    assert_eq!(keys(&reactions_reply), keys(&neither_reply));
    let mut with_limits = keys(&neither_reply);
    with_limits.push("limits".into());
    with_limits.sort();
    assert_eq!(keys(&limits_reply), with_limits);
    assert_eq!(keys(&both_reply), with_limits);
    for reply in [&limits_reply, &both_reply] {
        assert_eq!(reply["limits"], json!({"unbounded":false,"longBody":false}));
    }

    // Events: a message reaches every watch; a reaction only those that asked.
    let mina_key = key(3);
    let mut mina = endpoint.open(&mina_key, a.group).await.unwrap();
    let draft = mina.prepare(a.general, "Hej").unwrap();
    let message = hex::encode(draft.id());
    mina.transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let react = json!({"groupId":handle,"channelId":general,"messageId":message,"emoji":"👍"});
    profile
        .request(Operation::React, &react.to_string())
        .await
        .unwrap();
    for watch in [&mut reactions, &mut both] {
        let event = notice(watch, "reaction").await;
        assert_eq!(event["messageId"], json!(message));
        assert!(event.get("limits").is_none(), "{event}");
    }
    for watch in [&mut neither, &mut limits] {
        notice(watch, "message").await;
        while let Ok(event) =
            tokio::time::timeout(std::time::Duration::from_millis(300), watch.next()).await
        {
            let event = event.unwrap();
            assert_ne!(event["reason"], "reaction", "{event}");
            assert_ne!(event["reason"], "capabilities", "{event}");
        }
    }
    // Nothing changed, so no watch hears of capabilities.
    for watch in [&mut reactions, &mut both] {
        while let Ok(event) =
            tokio::time::timeout(std::time::Duration::from_millis(300), watch.next()).await
        {
            assert_ne!(event.unwrap()["reason"], "capabilities");
        }
    }
    drop((neither, reactions, limits, both, mina));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
