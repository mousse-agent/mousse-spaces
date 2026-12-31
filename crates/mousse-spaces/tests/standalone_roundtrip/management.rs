use super::*;

#[tokio::test]
async fn management_commands_travel_signed_and_lost_replies_resolve_by_status() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let jo = key(4);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let member = store
        .session(g.group, &mina)
        .unwrap()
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
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    for (op, action) in [
        (3, Action::Rename("Other".into())),
        (4, Action::AllowChannelCreation(false)),
        (
            5,
            Action::SetAdmin {
                member,
                admin: true,
            },
        ),
    ] {
        // A denial closes the session, so each attempt opens a new one.
        let mut guest = e.open(&jo, g.group).await.unwrap();
        assert_eq!(guest.command([op; 16], action).await, Err(Error::Denied));
    }

    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert_eq!(owner.revision().await.unwrap(), 2);
    assert_eq!(
        owner.command([6; 16], Action::Rename("Orbit".into())).await,
        Ok(None)
    );
    assert_eq!(
        owner
            .command([7; 16], Action::AllowChannelCreation(false))
            .await,
        Ok(None)
    );
    let draft = owner
        .prepare_command(
            [8; 16],
            Action::SetAdmin {
                member,
                admin: true,
            },
        )
        .unwrap();
    {
        // The reply is never read.
        let _unread = owner.transmit_command(&draft).await.unwrap();
        timeout(Duration::from_secs(10), async {
            while e
                .open(&mina, g.group)
                .await
                .unwrap()
                .revision()
                .await
                .unwrap()
                != 5
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    drop(owner);
    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert_eq!(owner.command_status(&draft).await, Ok(None));
    assert_eq!(owner.revision().await.unwrap(), 5);

    let mut stale = e.open(&mina, g.group).await.unwrap();
    owner
        .command([9; 16], Action::RemoveMember(member))
        .await
        .unwrap();
    assert_eq!(
        stale.command([10; 16], Action::Rename("Late".into())).await,
        Err(Error::Stale)
    );
    server.shutdown().await;
}

#[tokio::test]
async fn retention_is_set_by_moderators_and_reported_in_group_info() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo, sam) = (key(3), key(4), key(5));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, &mina).unwrap();
    for (op, k, admin) in [(2, &jo, false), (3, &sam, true)] {
        local
            .apply(
                [op; 16],
                u64::from(op) - 1,
                Command::Admit {
                    display: "Person".into(),
                    admin,
                    key: k.public_key(),
                },
            )
            .unwrap();
    }
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut member = e.open(&jo, g.group).await.unwrap();
    assert_eq!(member.group_info().await.unwrap().retention_days, 0);
    assert_eq!(
        member.command([4; 16], Action::SetRetention(30)).await,
        Err(Error::Denied)
    );
    let mut admin = e.open(&sam, g.group).await.unwrap();
    assert_eq!(
        admin.command([5; 16], Action::SetRetention(30)).await,
        Ok(None)
    );
    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert_eq!(owner.group_info().await.unwrap().retention_days, 30);
    assert_eq!(
        owner.command([6; 16], Action::SetRetention(7)).await,
        Ok(None)
    );
    let mut member = e.open(&jo, g.group).await.unwrap();
    assert_eq!(member.group_info().await.unwrap().retention_days, 7);
    server.shutdown().await;
}

#[tokio::test]
async fn only_clients_that_declare_the_floor_get_a_page_with_a_gap() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, &mina).unwrap();
    let now = now().unwrap();
    let old = now - 3 * 86_400_000;
    for id in [10, 11] {
        let m = spaces_core::wire::Message {
            group: g.group,
            channel: g.general,
            id: [id; 16],
            member: g.owner,
            author: mina.public_key(),
            created: old,
            text: "Hello".into(),
        };
        local.send(&m.signed(&mina).unwrap(), old).unwrap();
    }
    local
        .apply([2; 16], 1, Command::SetRetention { days: 1, now })
        .unwrap();
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let mut current = server.endpoint.open(&mina, g.group).await.unwrap();
    let page = current.history(g.general, None).await.unwrap();
    assert_eq!((page.head, page.floor, page.rows.len()), (2, 2, 0));
    let mut older = server.endpoint.clone();
    older.declare_features = false;
    let mut legacy = older.open(&mina, g.group).await.unwrap();
    assert!(matches!(
        legacy.history(g.general, None).await,
        Err(Error::UpdateRequired)
    ));
    // Live delivery from before the floor skips the purged messages.
    let (mut sub, heads) = server
        .endpoint
        .open(&mina, g.group)
        .await
        .unwrap()
        .subscribe(&[(g.general, 0)])
        .await
        .unwrap();
    assert_eq!(heads, [2]);
    let mut sender = server.endpoint.open(&mina, g.group).await.unwrap();
    let draft = sender.prepare(g.general, "After").unwrap();
    sender
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let event = timeout(Duration::from_secs(20), sub.next())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        event,
        spaces_client::Event::Message { seq: 3, .. }
    ));
    assert_eq!(sub.cursors(), [(g.general, 3)]);
    // A subscriber that did not declare the feature is closed with
    // update_required when the floor overtakes its cursor.
    let mut older = server.endpoint.clone();
    older.declare_features = false;
    let (mut legacy, _) = older
        .open(&mina, g.group)
        .await
        .unwrap()
        .subscribe(&[(g.general, 0)])
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(20), legacy.next())
            .await
            .unwrap(),
        Err(Error::UpdateRequired)
    ));
    server.shutdown().await;
}
