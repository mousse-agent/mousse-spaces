use super::*;
use spaces_client::{PAGE_LIMIT, ROSTER_PAGE};
use spaces_core::Selection;

#[tokio::test]
async fn directory_pages_follow_live_grants_and_revision() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let jo = key(4);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(40), [1; 16], "Atlas", "Sam").unwrap();
    let seed = store.session(g.group, &mina).unwrap();
    let guest = seed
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
    for i in 0..=PAGE_LIMIT as u8 {
        seed.apply(
            [i + 3; 16],
            u64::from(i) + 2,
            Command::RegisterBot {
                name: format!("Bot {i}"),
                key: key(i + 5).public_key(),
            },
        )
        .unwrap();
    }
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let mut reader = e.open(&jo, g.group).await.unwrap();
    assert_eq!(reader.members(None, 0).await, Err(Error::Limit));
    assert_eq!(reader.bots(None, ROSTER_PAGE + 1).await, Err(Error::Limit));
    let first = reader.members(None, 1).await.unwrap();
    let last = reader.members(first.next, 1).await.unwrap();
    assert_eq!(first.next, Some(first.items[0].id));
    assert!(first.items[0].id < last.items[0].id);
    assert_eq!(last.next, None);
    let bots = reader.bots(None, PAGE_LIMIT).await.unwrap();
    assert_eq!(bots.items.len(), PAGE_LIMIT as usize);
    let tail = reader.bots(bots.next, PAGE_LIMIT).await.unwrap();
    assert_eq!(tail.items.len(), 1);
    assert_eq!(tail.next, None);
    let selected = tail.items[0].id;
    let shared = owner
        .command(
            [50; 16],
            Action::CreateChannel(Selection {
                name: "Design".into(),
                members: vec![g.owner, guest],
                bots: vec![selected],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reader.bots(bots.next, PAGE_LIMIT).await, Err(Error::Stale));
    assert_eq!(reader.revision().await.unwrap(), first.revision);
    let hidden = owner
        .command([51; 16], Action::Private("Audit".into()))
        .await
        .unwrap()
        .unwrap();
    let draft = owner.prepare(shared, "First").unwrap();
    owner
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();

    let view = reader.group_directory().await.unwrap();
    assert_eq!(view.group_id, g.group);
    assert_eq!(view.my_member_id, guest);
    assert_eq!(view.role, "member");
    assert_eq!(view.settings.revision, owner.revision().await.unwrap());
    assert_eq!(view.members.len(), 2);
    assert!(view
        .members
        .iter()
        .any(|m| m.id == g.owner && m.role == "owner"));
    assert_eq!(view.bots.len(), PAGE_LIMIT as usize + 1);
    assert!(view
        .bots
        .iter()
        .all(|b| !b.online && b.owner_member_id == g.owner));
    assert_eq!(view.bots.last().unwrap().id, selected);
    assert_eq!(view.channels.len(), 2);
    let general = reader.channel_info(g.general).await.unwrap();
    assert_eq!(general.summary, view.channels[0]);
    assert!(general.summary.is_general && !general.can_manage);
    assert_eq!(general.summary.head, 0);
    assert_eq!(
        general.bot_ids,
        view.bots.iter().map(|b| b.id).collect::<Vec<_>>()
    );
    let page = reader.channel_list(None, 1).await.unwrap();
    assert_eq!(page.next, Some(g.general));
    let end = reader.channel_list(page.next, 1).await.unwrap();
    assert_eq!(end.next, None);
    let info = reader.channel_info(shared).await.unwrap();
    assert_eq!(info.summary, view.channels[1]);
    assert_eq!(info.summary, end.items[0]);
    assert_eq!(info.summary.head, 1);
    assert_eq!(info.member_ids, general.member_ids);
    assert_eq!(info.bot_ids, vec![selected]);
    assert!(!info.can_manage && !info.admins_only && !info.muted);
    assert!(owner.channel_info(shared).await.unwrap().can_manage);
    for id in [hidden, other.general] {
        let mut denied = e.open(&jo, g.group).await.unwrap();
        assert_eq!(denied.channel_info(id).await, Err(Error::Denied));
    }

    owner
        .command(
            [52; 16],
            Action::UpdateChannel(
                shared,
                Selection {
                    name: "Design".into(),
                    members: vec![g.owner],
                    bots: vec![],
                },
            ),
        )
        .await
        .unwrap();
    // Recheck access before exposing a revision mismatch or any selection.
    assert_eq!(reader.channel_info(shared).await, Err(Error::Denied));
    let mut reader = e.open(&jo, g.group).await.unwrap();
    let refreshed = reader.group_directory().await.unwrap();
    assert_eq!(refreshed.channels, vec![general.summary]);
    owner
        .command(
            [53; 16],
            Action::Revoke {
                member: guest,
                device: reader.device_id(),
            },
        )
        .await
        .unwrap();
    assert_eq!(reader.members(None, 1).await, Err(Error::Denied));
    server.shutdown().await;
}

#[tokio::test]
async fn removing_the_channel_cursor_allows_refresh_on_the_same_connection() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let jo = key(4);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let other = store.create(&key(40), [1; 16], "Other", "Sam").unwrap();
    let seed = store.session(g.group, &mina).unwrap();
    let guest = seed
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
    for i in 0..PAGE_LIMIT as u8 {
        seed.apply(
            [i + 3; 16],
            u64::from(i) + 2,
            Command::Create(Selection {
                name: format!("Room {i:02}"),
                members: vec![g.owner, guest],
                bots: vec![],
            }),
        )
        .unwrap();
    }
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let mut reader = e.open(&jo, g.group).await.unwrap();
    let mut other_reader = e.open(&jo, g.group).await.unwrap();
    let first = reader.channel_list(None, PAGE_LIMIT).await.unwrap();
    let cursor = first.next.unwrap();
    let tail = owner.channel_list(first.next, PAGE_LIMIT).await.unwrap();
    assert_eq!(tail.items.len(), 1);
    owner
        .command(
            [50; 16],
            Action::UpdateChannel(
                cursor,
                Selection {
                    name: first.items.last().unwrap().name.clone(),
                    members: vec![g.owner],
                    bots: vec![],
                },
            ),
        )
        .await
        .unwrap();

    // A cursor issued on a different connection is still just a hidden ID.
    assert_eq!(
        other_reader.channel_list(first.next, PAGE_LIMIT).await,
        Err(Error::Denied)
    );
    let mut foreign = e.open(&jo, g.group).await.unwrap();
    assert_eq!(
        foreign.channel_list(Some(other.general), PAGE_LIMIT).await,
        Err(Error::Denied)
    );
    assert_eq!(
        reader.channel_list(first.next, PAGE_LIMIT).await,
        Err(Error::Stale)
    );
    assert_eq!(reader.revision().await.unwrap(), first.revision);
    let refreshed = reader.group_directory().await.unwrap();
    assert_eq!(refreshed.channels.len(), PAGE_LIMIT as usize);
    assert_eq!(refreshed.channels.last(), tail.items.first());
    assert!(refreshed.channels.iter().all(|row| row.id != cursor));
    // Retrying a spent cursor does not keep the socket alive.
    assert_eq!(
        reader.channel_list(first.next, PAGE_LIMIT).await,
        Err(Error::Denied)
    );

    // An issued cursor must never turn device revocation into a retryable read.
    let mut revoked = e.open(&jo, g.group).await.unwrap();
    let before_revoke = revoked.channel_list(None, 1).await.unwrap();
    assert_eq!(before_revoke.next, Some(g.general));
    owner
        .command(
            [51; 16],
            Action::Revoke {
                member: guest,
                device: revoked.device_id(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        revoked.channel_list(before_revoke.next, 1).await,
        Err(Error::Denied)
    );
    server.shutdown().await;
}
