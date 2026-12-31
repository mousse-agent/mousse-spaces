use super::*;
use spaces_core::Selection;

#[tokio::test]
async fn leave_transfer_and_delete_follow_group_roles() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo, sam, build) = (key(3), key(4), key(5), key(6));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, &mina).unwrap();
    let admit = |op: u8, display: &str, k: &SoftwareKey, rev: u64| {
        local
            .apply(
                [op; 16],
                rev,
                Command::Admit {
                    display: display.into(),
                    admin: false,
                    key: k.public_key(),
                },
            )
            .unwrap()
            .id
    };
    let jo_id = admit(2, "Jo", &jo, 1);
    let sam_id = admit(3, "Sam", &sam, 2);
    let bot = store
        .session(g.group, &jo)
        .unwrap()
        .apply(
            [4; 16],
            3,
            Command::RegisterBot {
                name: "Build".into(),
                key: build.public_key(),
            },
        )
        .unwrap()
        .id;
    let design = local
        .apply(
            [5; 16],
            4,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, jo_id],
                bots: vec![bot],
            }),
        )
        .unwrap()
        .id;
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;

    // The only owner cannot leave without transferring ownership first.
    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert_eq!(
        owner.command([6; 16], Action::RemoveMember(g.owner)).await,
        Err(Error::Denied)
    );

    // Leaving removes the member's grants, devices and the bots they own.
    // A lost reply to the leave is still recovered by status, and nothing else.
    let mut leaver = e.open(&jo, g.group).await.unwrap();
    let leave = leaver
        .prepare_command([7; 16], Action::RemoveMember(jo_id))
        .unwrap();
    let left_at = leaver.revision().await.unwrap() + 1;
    lose_reply(leaver, &leave, e, &mina, g.group).await;
    // Later Group changes stay invisible to the departed device.
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner
        .command([30; 16], Action::Rename("Later".into()))
        .await
        .unwrap();
    let mut departed = e.open(&jo, g.group).await.unwrap();
    assert_eq!(departed.revision().await.unwrap(), left_at);
    assert_eq!(departed.command_status(&leave).await, Ok(None));
    let mut departed = e.open(&jo, g.group).await.unwrap();
    assert!(matches!(
        departed.history(g.general, None).await,
        Err(Error::Denied)
    ));
    assert!(matches!(e.open(&build, g.group).await, Err(Error::Denied)));
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let info = owner.channel_info(design).await.unwrap();
    assert_eq!(info.member_ids, [g.owner]);
    assert!(info.bot_ids.is_empty());

    // Only the owner transfers, and only with the successor's fresh consent.
    let mut successor = e.open(&sam, g.group).await.unwrap();
    let forged = owner.accept_ownership([8; 16]).await.unwrap();
    assert_eq!(
        owner
            .command(
                [8; 16],
                Action::TransferOwner {
                    successor: sam_id,
                    acceptance: forged,
                },
            )
            .await,
        Err(Error::Denied)
    );
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let other_op = successor.accept_ownership([10; 16]).await.unwrap();
    assert_eq!(
        owner
            .command(
                [9; 16],
                Action::TransferOwner {
                    successor: sam_id,
                    acceptance: other_op,
                },
            )
            .await,
        Err(Error::Denied)
    );
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let acceptance = successor.accept_ownership([11; 16]).await.unwrap();
    let draft = owner
        .prepare_command(
            [11; 16],
            Action::TransferOwner {
                successor: sam_id,
                acceptance,
            },
        )
        .unwrap();
    assert_eq!(
        owner
            .transmit_command(&draft)
            .await
            .unwrap()
            .acknowledge()
            .await,
        Ok(None)
    );
    // The former owner, now an admin, can still resolve its receipt.
    let mut former = e.open(&mina, g.group).await.unwrap();
    assert_eq!(former.command_status(&draft).await, Ok(None));
    assert_eq!(
        former.command([12; 16], Action::DeleteGroup).await,
        Err(Error::Denied)
    );
    // The former owner may now leave; the new owner may not.
    let mut new_owner = e.open(&sam, g.group).await.unwrap();
    assert_eq!(
        new_owner
            .command([13; 16], Action::RemoveMember(sam_id))
            .await,
        Err(Error::Denied)
    );

    // Deleting the Group ends every session, including open ones.
    // The idle socket is closed by the server, not refused on its next request.
    let mut watcher = e.open(&mina, g.group).await.unwrap();
    let new_owner = e.open(&sam, g.group).await.unwrap();
    let delete = new_owner
        .prepare_command([14; 16], Action::DeleteGroup)
        .unwrap();
    lose_reply(new_owner, &delete, e, &mina, g.group).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(matches!(
        watcher.history(g.general, None).await,
        Err(Error::Transport)
    ));
    let mut departed = e.open(&sam, g.group).await.unwrap();
    assert_eq!(departed.command_status(&delete).await, Ok(None));
    assert!(matches!(e.open(&mina, g.group).await, Err(Error::Denied)));
    server.shutdown().await;
}

/// Send without reading the reply, then wait until the command has committed.
async fn lose_reply(
    mut sender: spaces_client::Client<'_>,
    saved: &spaces_client::PreparedCommand,
    e: &Endpoint,
    observer: &SoftwareKey,
    group: Id,
) {
    let expected = sender.revision().await.unwrap() + 1;
    let _unread = sender.transmit_command(saved).await.unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            match e.open(observer, group).await {
                Ok(mut c) => {
                    if c.revision().await.unwrap() >= expected {
                        return;
                    }
                }
                // After deletion the observer can no longer open.
                Err(_) => return,
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_running_server_checks_a_group_file_once() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let first = server.endpoint.open(&mina, g.group).await.unwrap();

    // Harmless to these requests, but refused when the file is opened.
    let slot = root.path().join("spaces").join(hex::encode(g.group));
    let db = rusqlite::Connection::open(slot.join("space.sqlite")).unwrap();
    db.execute_batch(
        "PRAGMA foreign_keys=OFF;
         INSERT INTO channel_members VALUES(randomblob(16),randomblob(16));",
    )
    .unwrap();
    drop(db);

    // Signing in again, refusing a stranger, reading and changing the Group.
    drop(first);
    assert!(server.endpoint.open(&key(4), g.group).await.is_err());
    let mut client = server.endpoint.open(&mina, g.group).await.unwrap();
    assert_eq!(client.history(g.general, None).await.unwrap().head, 0);
    client
        .command([2; 16], Action::Rename("Later".into()))
        .await
        .unwrap();
    assert_eq!(client.history(g.general, None).await.unwrap().head, 0);
    server.shutdown().await;

    let server = Keys::generate().start(root.path()).await;
    assert!(server.endpoint.open(&mina, g.group).await.is_err());
    server.shutdown().await;
}
