//! Groups whose people and bots no longer fit one reply or one old page.
use super::*;
use rusqlite::{params, Connection};
use spaces_client::ROSTER_PAGE;

/// Together far above what one 16 KiB `channel.info` reply held (about 950).
pub(super) const PEOPLE: usize = 1_500;
pub(super) const BOTS: usize = 1_200;
const PENDING: usize = 600;

pub(super) fn id(kind: u8, n: usize) -> Id {
    let mut id = [kind; 16];
    id[8..].copy_from_slice(&(n as u64).to_be_bytes());
    id
}

/// Mina's Group with Jo, and the rest of the crowd written straight to its file.
pub(super) async fn crowd(root: &Path) -> (Running, Id, Id, Id) {
    let mut store = Service::open(root).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        admin: false,
        key: key(4).public_key(),
    };
    let owner = store.session(g.group, &key(3)).unwrap();
    let jo = owner.apply([2; 16], 1, admit).unwrap().id;
    // A bot waiting for Jo makes the table the others wait in.
    let waiting = Command::RegisterBotFor {
        name: "Waiting".into(),
        key: key(5).public_key(),
        owner: jo,
    };
    owner.apply([3; 16], 2, waiting).unwrap();
    drop(store);
    let file = root.join("spaces").join(hex::encode(g.group));
    let mut db = Connection::open(file.join("space.sqlite")).unwrap();
    let tx = db.transaction().unwrap();
    for n in 0..PEOPLE - 2 {
        tx.execute(
            "INSERT INTO members(id,display,role) VALUES(?,?,'member')",
            params![id(0x40, n), format!("Person {n}")],
        )
        .unwrap();
    }
    let bot = |kind, n, enabled| {
        // Only registration checks that a key is a real one.
        let mut public = [4; 65];
        public[1..17].copy_from_slice(&id(kind, n));
        tx.execute(
            "INSERT INTO bots(id,name,pub,owner,runner,enabled)
             SELECT ?,?,?,?,id,? FROM devices WHERE member_id=?",
            params![
                id(kind, n),
                format!("Bot {n}"),
                public,
                g.owner,
                enabled,
                g.owner
            ],
        )
        .unwrap();
    };
    for n in 0..BOTS {
        bot(0x50, n, true);
    }
    for n in 0..PENDING - 1 {
        bot(0x60, n, false);
        let waiting = "INSERT INTO pending_bots VALUES(?)";
        tx.execute(waiting, [id(0x60, n)]).unwrap();
    }
    tx.commit().unwrap();
    drop(db);
    let server = Keys::generate().start(root).await;
    (server, g.group, g.general, jo)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn everyone_in_a_large_group_is_listed_and_can_post() {
    let root = tempfile::tempdir().unwrap();
    let (server, group, general, jo) = crowd(root.path()).await;
    let (mina, guest) = (key(3), key(4));
    let mut reader = server.endpoint.open(&guest, group).await.unwrap();
    let view = reader.group_directory().await.unwrap();
    assert_eq!((view.members.len(), view.bots.len()), (PEOPLE, BOTS));
    assert_eq!(
        reader.members(None, ROSTER_PAGE + 1).await.err(),
        Some(Error::Limit)
    );
    let info = reader.channel_info(general).await.unwrap();
    let people: Vec<Id> = view.members.iter().map(|m| m.id).collect();
    let bots: Vec<Id> = view.bots.iter().map(|b| b.id).collect();
    assert_eq!((info.member_ids, info.bot_ids), (people, bots));
    let state = reader.channel_state(general).await.unwrap();
    assert!(state.member_ids.is_empty() && state.bot_ids.is_empty());
    assert_eq!(state.summary, info.summary);

    let draft = reader.prepare(general, "Hello all").unwrap();
    let sent = reader.transmit(&draft).await.unwrap();
    assert_eq!(sent.acknowledge().await.unwrap().seq, 1);

    let mut owner = server.endpoint.open(&mina, group).await.unwrap();
    assert_eq!(owner.pending_bots().await.unwrap().len(), PENDING);

    // Reading lists again and again stays within one socket.
    for _ in 0..20 {
        reader.group_directory().await.unwrap();
    }
    for _ in 0..90 {
        assert_eq!(owner.pending_bots().await.unwrap().len(), PENDING);
    }
    // Bots withdrawn one by one while the list is read: whatever comes back is
    // the whole list of one moment, never a mix of two.
    let endpoint = server.endpoint.clone();
    let withdrawing = tokio::spawn(async move {
        let mina = key(3);
        let mut other = endpoint.open(&mina, group).await.unwrap();
        for n in 0..20u8 {
            let gone = Action::RemoveBot(id(0x60, usize::from(n)));
            other.command([200 - n; 16], gone).await.unwrap();
        }
    });
    let mut fewest = PENDING;
    while !withdrawing.is_finished() {
        match owner.pending_bots().await {
            Ok(bots) => {
                let gone = (0..20).take_while(|n| !bots.iter().any(|b| b.0 == id(0x60, *n)));
                assert_eq!(bots.len(), PENDING - gone.count());
                assert!(bots.len() <= fewest);
                fewest = bots.len();
            }
            Err(e) => assert_eq!(e, Error::Stale),
        }
    }
    withdrawing.await.unwrap();
    assert_eq!(owner.pending_bots().await.unwrap().len(), PENDING - 20);
    let mut owner = server.endpoint.open(&mina, group).await.unwrap();
    // Someone removed while a client pages through gets nothing more.
    owner
        .command([9; 16], Action::RemoveMember(jo))
        .await
        .unwrap();
    assert_eq!(
        reader.channel_info(general).await.err(),
        Some(Error::Denied)
    );
    server.shutdown().await;
}

/// The helper gives one read 30 seconds. With every page checking the whole
/// file, or reading the pages before it, a Group this large took longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_of_forty_thousand_is_read_in_time() {
    let root = tempfile::tempdir().unwrap();
    let (server, group, general, jo) = crowd(root.path()).await;
    let file = root.path().join("spaces").join(hex::encode(group));
    let mut db = Connection::open(file.join("space.sqlite")).unwrap();
    let tx = db.transaction().unwrap();
    for n in 0..40_000 {
        let row = params![id(0x41, n), format!("More {n}")];
        let more = "INSERT INTO members(id,display,role) VALUES(?,?,'member')";
        tx.execute(more, row).unwrap();
    }
    tx.commit().unwrap();
    drop(db);
    let (mina, guest) = (key(3), key(4));
    let mut reader = server.endpoint.open(&guest, group).await.unwrap();
    let limit = std::time::Duration::from_secs(30);
    let view = tokio::time::timeout(limit, reader.group_directory()).await;
    let view = view.expect("in time").unwrap();
    assert_eq!(view.members.len(), PEOPLE + 40_000);
    let info = tokio::time::timeout(limit, reader.channel_info(general)).await;
    let info = info.expect("in time").unwrap();
    assert_eq!(info.member_ids.len(), PEOPLE + 40_000);

    // The pages share one opened file, never one answer: someone removed
    // between two of them gets nothing more.
    let first = reader.members(None, ROSTER_PAGE).await.unwrap();
    let mut owner = server.endpoint.open(&mina, group).await.unwrap();
    let removed = owner.command([9; 16], Action::RemoveMember(jo)).await;
    removed.unwrap();
    let second = reader.members(first.next, ROSTER_PAGE).await;
    assert_eq!(second.err(), Some(Error::Denied));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_client_is_told_to_update_instead_of_getting_part_of_a_list() {
    let root = tempfile::tempdir().unwrap();
    let (server, group, general, _) = crowd(root.path()).await;
    let mut older = server.endpoint.clone();
    older.declare_features = false;
    let mina = key(3);
    let mut client = older.open(&mina, group).await.unwrap();
    assert_eq!(
        client.channel_info(general).await.err(),
        Some(Error::UpdateRequired)
    );
    let mut client = older.open(&mina, group).await.unwrap();
    assert_eq!(
        client.pending_bots().await.err(),
        Some(Error::UpdateRequired)
    );
    server.shutdown().await;
}
