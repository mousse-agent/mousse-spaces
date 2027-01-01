use super::*;
use spaces_client::{Client, PreparedCommand};
use spaces_core::Selection;

fn select(name: &str, people: &[Id], bots: &[Id]) -> Selection {
    Selection {
        name: name.into(),
        members: people.to_vec(),
        bots: bots.to_vec(),
    }
}

async fn lose_reply(mut sender: Client<'_>, saved: &PreparedCommand, observer: &mut Client<'_>) {
    let expected = sender.revision().await.unwrap() + 1;
    let _unread = sender.transmit_command(saved).await.unwrap();
    timeout(Duration::from_secs(10), async {
        while observer.group_info().await.unwrap().revision < expected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(observer.revision().await.unwrap(), expected);
}

async fn retry(client: &mut Client<'_>, saved: &PreparedCommand) -> Id {
    let id = client
        .transmit_command(saved)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.command_status(saved).await, Ok(Some(id)));
    id
}

fn check_bots(store: &Service, group: Id, channel: Id, included: &[u8]) {
    for n in [5, 6, 7] {
        let bot = store.session(group, &key(n)).unwrap();
        let visible = bot.view().unwrap().channels.iter().any(|c| c.id == channel);
        assert_eq!(visible, included.contains(&n));
        let page = bot.listing(&newest(channel), ROOM, now().unwrap());
        if visible {
            assert_eq!(page.unwrap().head, 1);
        } else {
            assert!(matches!(
                page,
                Err(spaces_store::Error::Policy(spaces_core::Error::Denied))
            ));
        }
    }
}

#[tokio::test]
async fn signed_create_and_replace_survive_lost_replies() {
    let root = tempfile::tempdir().unwrap();
    let outbox = tempfile::tempdir().unwrap();
    let path = outbox.path().join("create");
    let keys = Keys::generate();
    let mina = key(3);
    let jo = key(4);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &mina).unwrap();
    let guest = owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: jo.public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let bot = |n: u8, name: &str| {
        owner
            .apply(
                [n; 16],
                u64::from(n - 1),
                Command::RegisterBot {
                    name: name.into(),
                    key: key(n + 2).public_key(),
                },
            )
            .unwrap()
            .id
    };
    let notes = bot(3, "Notes");
    let build = bot(4, "Build");
    let logs = bot(5, "Logs");
    let general = owner.info(g.general).unwrap().selection;
    drop(store);

    let first = keys.start(root.path()).await;
    let e = &first.endpoint;
    let owner = e.open(&mina, g.group).await.unwrap();
    let mut reader = e.open(&jo, g.group).await.unwrap();
    for bad in [
        select("Design", &[guest], &[]),
        select("Design", &[g.owner, g.owner], &[]),
        select("Design", &[g.owner], &[notes, notes]),
    ] {
        assert!(matches!(
            owner.prepare_command([6; 16], Action::CreateChannel(bad)),
            Err(Error::Invalid)
        ));
    }
    let choice = select(" Design ", &[guest, g.owner], &[notes, logs]);
    let draft = owner
        .prepare_command_at([6; 16], 5, Action::CreateChannel(choice))
        .unwrap();
    draft.save(&path).unwrap();
    lose_reply(owner, &draft, &mut reader).await;
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let saved = owner.load_command(&path).unwrap();
    let channel = retry(&mut owner, &saved).await;
    assert_eq!(owner.revision().await.unwrap(), 6);
    let message = owner.prepare(channel, "First").unwrap();
    owner
        .transmit(&message)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert_eq!(reader.list(&newest(channel)).await.unwrap().head, 1);
    let only_jo = select("Mine", &[guest], &[]);
    assert_eq!(
        reader
            .command([7; 16], Action::UpdateChannel(channel, only_jo))
            .await,
        Err(Error::Denied)
    );
    first.shutdown().await;

    // Inspect the real offline store between listener lifetimes.
    let store = Service::open(root.path()).unwrap();
    let info = store
        .session(g.group, &mina)
        .unwrap()
        .info(channel)
        .unwrap();
    assert_eq!(info.selection.name, "Design");
    assert_eq!(info.selection.members.len(), 2);
    assert_eq!(info.selection.bots.len(), 2);
    check_bots(&store, g.group, channel, &[5, 7]);
    drop(store);

    let second = keys.start(root.path()).await;
    let e = &second.endpoint;
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let mut stale = e.open(&mina, g.group).await.unwrap();
    let edit = |name| Action::UpdateChannel(channel, select(name, &[g.owner], &[build]));
    owner
        .command([7; 16], Action::Private("Scratch".into()))
        .await
        .unwrap();
    assert!(matches!(
        owner.prepare_command_at([8; 16], 6, edit("Review")),
        Err(Error::Stale)
    ));
    assert_eq!(
        stale.command([8; 16], edit("Review")).await,
        Err(Error::Stale)
    );
    assert_eq!(
        owner.command([8; 16], edit("sCrAtCh")).await,
        Err(Error::NameUnavailable)
    );
    let mut invalid = e.open(&mina, g.group).await.unwrap();
    assert_eq!(
        invalid
            .command(
                [8; 16],
                Action::UpdateChannel(g.general, select("Review", &[g.owner], &[]))
            )
            .await,
        Err(Error::Denied)
    );
    let owner = e.open(&mina, g.group).await.unwrap();
    let mut reader = e.open(&jo, g.group).await.unwrap();
    assert_eq!(reader.list(&newest(channel)).await.unwrap().head, 1);
    let replace = owner
        .prepare_command_at([8; 16], 7, edit("Review"))
        .unwrap();
    lose_reply(owner, &replace, &mut reader).await;
    assert!(matches!(
        reader.list(&newest(channel)).await,
        Err(Error::Denied)
    ));
    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert_eq!(retry(&mut owner, &replace).await, channel);
    assert_eq!(retry(&mut owner, &saved).await, channel);
    assert_eq!(owner.revision().await.unwrap(), 8);
    denied_history(e, &jo, g.group, channel).await;
    let mut reader = e.open(&jo, g.group).await.unwrap();
    assert!(reader.list(&newest(g.general)).await.is_ok());
    // Losing the channel also cuts off the original creator's receipt.
    let shared = select("Shared", &[guest, g.owner], &[]);
    let create = reader
        .prepare_command([9; 16], Action::CreateChannel(shared))
        .unwrap();
    let shared_id = retry(&mut reader, &create).await;
    let edit = reader
        .prepare_command(
            [10; 16],
            Action::UpdateChannel(shared_id, select("Renamed", &[guest, g.owner], &[])),
        )
        .unwrap();
    assert_eq!(retry(&mut reader, &edit).await, shared_id);
    let private = reader
        .prepare_command([11; 16], Action::Private("Mine".into()))
        .unwrap();
    let mine = retry(&mut reader, &private).await;
    let change_mine = || Action::UpdateChannel(mine, select("Changed", &[guest], &[]));
    // Both targets are still accessible. Reusing the shared edit ID conflicts.
    let changed = reader.prepare_command([10; 16], change_mine()).unwrap();
    assert_eq!(reader.command_status(&changed).await, Err(Error::Conflict));
    assert_eq!(owner.group_info().await.unwrap().revision, 11);
    let remove = Action::UpdateChannel(shared_id, select("Renamed", &[g.owner], &[]));
    assert_eq!(owner.command([12; 16], remove).await, Ok(Some(shared_id)));
    for saved in [&create, &edit, &changed] {
        let mut reader = e.open(&jo, g.group).await.unwrap();
        assert_eq!(reader.command_status(saved).await, Err(Error::Denied));
    }
    let mut reader = e.open(&jo, g.group).await.unwrap();
    let retry_changed = reader.transmit_command(&changed).await.unwrap();
    assert_eq!(retry_changed.acknowledge().await, Err(Error::Denied));
    let mut reader = e.open(&jo, g.group).await.unwrap();
    assert_eq!(retry(&mut reader, &private).await, mine);
    assert_eq!(reader.revision().await.unwrap(), 12);
    // Even with the current revision, this ID cannot be reused to edit Mine.
    assert_eq!(
        reader.command([10; 16], change_mine()).await,
        Err(Error::Denied)
    );
    assert_eq!(reader.revision().await.unwrap(), 12);
    second.shutdown().await;

    let store = Service::open(root.path()).unwrap();
    let owner = store.session(g.group, &mina).unwrap();
    let mine = store.session(g.group, &jo).unwrap().info(mine).unwrap();
    assert_eq!(mine.selection.name, "Mine");
    assert!(mine.can_manage);
    let info = owner.info(channel).unwrap();
    assert_eq!(info.revision, 12);
    assert_eq!(info.selection.name, "Review");
    assert_eq!(info.selection.members, [g.owner]);
    assert_eq!(info.selection.bots, [build]);
    check_bots(&store, g.group, channel, &[6]);
    let after = owner.info(g.general).unwrap().selection;
    assert_eq!(after.name, general.name);
    assert_eq!(after.members, general.members);
    assert_eq!(after.bots, general.bots);
}
