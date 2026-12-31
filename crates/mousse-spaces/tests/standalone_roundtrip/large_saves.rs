//! One save of who may use a channel, for more people and bots than a frame holds.
use super::large_rosters::{crowd, id, BOTS, PEOPLE};
use super::*;
use spaces_core::Selection;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_for_thousands_applies_whole_or_not_at_all() {
    let root = tempfile::tempdir().unwrap();
    let (server, group, general, jo) = crowd(root.path()).await;
    let e = &server.endpoint;
    let (mina, guest) = (key(3), key(4));
    let mut owner = e.open(&mina, group).await.unwrap();
    let all = owner.channel_info(general).await.unwrap();
    assert_eq!((all.member_ids.len(), all.bot_ids.len()), (PEOPLE, BOTS));
    let everyone = |name: &str| Selection {
        name: name.into(),
        members: all.member_ids.clone(),
        bots: all.bot_ids.clone(),
    };
    let start = owner.revision().await.unwrap();

    // The connection is lost with parts still missing: nothing happened, and
    // the same saved command then runs once, however often it is sent.
    let create = Action::CreateChannel(everyone("Everyone"));
    let saved = owner.prepare_command([21; 16], create).unwrap();
    let file = root.path().join("saved");
    saved.save(&file).unwrap();
    {
        let mut lost = e.open(&mina, group).await.unwrap();
        let sending = lost.transmit_command(&saved);
        let _ = timeout(Duration::from_millis(1), sending).await;
    }
    let mut owner = e.open(&mina, group).await.unwrap();
    let saved = owner.load_command(&file).unwrap();
    let sent = owner.transmit_command(&saved).await.unwrap();
    let room = sent.acknowledge().await.unwrap().unwrap();
    let again = owner.transmit_command(&saved).await.unwrap();
    assert_eq!(again.acknowledge().await.unwrap(), Some(room));
    assert_eq!(owner.command_status(&saved).await.unwrap(), Some(room));
    assert_eq!(owner.revision().await.unwrap(), start + 1);
    let info = owner.channel_info(room).await.unwrap();
    assert_eq!(
        (&info.member_ids, &info.bot_ids),
        (&all.member_ids, &all.bot_ids)
    );
    let mut reader = e.open(&guest, group).await.unwrap();
    assert_eq!(
        reader.channel_info(room).await.unwrap().member_ids.len(),
        PEOPLE
    );

    // One wrong name among thousands changes nothing for anybody.
    let mut wrong = everyone("Renamed");
    wrong.members.push([0xee; 16]);
    wrong.bots.pop();
    let mut other = e.open(&mina, group).await.unwrap();
    let refused = other
        .command([22; 16], Action::UpdateChannel(room, wrong))
        .await;
    assert_eq!(refused, Err(Error::Denied));
    let mut owner = e.open(&mina, group).await.unwrap();
    assert_eq!(owner.revision().await.unwrap(), start + 1);
    let kept = owner.channel_info(room).await.unwrap();
    assert_eq!(
        (kept.summary.name.as_str(), kept.bot_ids.len()),
        ("Everyone", BOTS)
    );

    // A save reviewed before somebody was removed is refused as stale.
    let old = Action::UpdateChannel(room, everyone("Late"));
    let old = owner.prepare_command([23; 16], old).unwrap();
    let mut remover = e.open(&mina, group).await.unwrap();
    let gone = Action::RemoveMember(id(0x40, 7));
    remover.command([24; 16], gone).await.unwrap();
    let late = owner.transmit_command(&old).await.unwrap();
    assert_eq!(late.acknowledge().await, Err(Error::Stale));

    // Taking one person out of thousands ends that person's access only.
    let mut owner = e.open(&mina, group).await.unwrap();
    let mut fewer = everyone("Everyone");
    fewer.members.retain(|m| *m != jo && *m != id(0x40, 7));
    let edit = Action::UpdateChannel(room, fewer.clone());
    owner.command([25; 16], edit).await.unwrap();
    let mut reader = e.open(&guest, group).await.unwrap();
    assert_eq!(reader.channel_info(room).await.err(), Some(Error::Denied));
    let info = owner.channel_info(room).await.unwrap();
    assert_eq!((info.member_ids, info.bot_ids), (fewer.members, fewer.bots));

    // Most of them leave, and their bots with them. The first save's receipt
    // can still be asked for with the whole save.
    let file = root.path().join("spaces").join(hex::encode(group));
    let db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(
        "UPDATE bots SET enabled=0;
         UPDATE members SET active=0 WHERE role='member' AND id IN
            (SELECT id FROM members WHERE display LIKE 'Person %');",
    )
    .unwrap();
    drop(db);
    let mut owner = e.open(&mina, group).await.unwrap();
    assert_eq!(owner.group_directory().await.unwrap().members.len(), 2);
    assert_eq!(owner.command_status(&saved).await.unwrap(), Some(room));

    // Someone who may not edit the channel cannot, however the save arrives.
    let mut reader = e.open(&guest, group).await.unwrap();
    let theirs = Selection {
        name: "Taken".into(),
        members: vec![jo],
        bots: vec![],
    };
    let taken = reader
        .command([26; 16], Action::UpdateChannel(room, theirs))
        .await;
    assert_eq!(taken, Err(Error::Denied));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_server_is_never_sent_part_of_a_save() {
    let root = tempfile::tempdir().unwrap();
    let (server, group, _, _) = crowd(root.path()).await;
    let mina = key(3);
    let mut older = server.endpoint.clone();
    older.declare_features = false;
    let mut owner = older.open(&mina, group).await.unwrap();
    let view = owner.group_directory().await.unwrap();
    let save = |people: usize| {
        let mut members: Vec<Id> = view.members.iter().map(|m| m.id).take(people).collect();
        if !members.contains(&view.my_member_id) {
            members.push(view.my_member_id);
        }
        Action::CreateChannel(Selection {
            name: format!("Room {people}"),
            members,
            bots: vec![],
        })
    };
    // Refused before anything is sent: the same connection still works.
    let refused = owner.command([21; 16], save(PEOPLE)).await;
    assert_eq!(refused, Err(Error::Limit));
    owner.command([22; 16], save(900)).await.unwrap();
    server.shutdown().await;
}
