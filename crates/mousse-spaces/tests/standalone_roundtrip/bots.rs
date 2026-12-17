use super::*;
use spaces_client::ReplyStatus;
use spaces_core::Selection;

#[tokio::test]
async fn a_bot_logs_in_reads_mentions_and_replies() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let jo = key(4);
    let build_key = key(20);
    let notes_key = key(21);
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
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let register = |n: &str, k: &SoftwareKey| Action::RegisterBot {
        name: n.into(),
        key: k.public_key(),
        owner: jo_id,
    };
    let build = owner
        .command([3; 16], register("Build", &build_key))
        .await
        .unwrap()
        .unwrap();
    let notes = owner
        .command([4; 16], register("Notes", &notes_key))
        .await
        .unwrap()
        .unwrap();
    // Bots registered for Jo wait for Jo's consent.
    assert!(e.open_bot(&build_key, g.group).await.is_err());
    assert_eq!(owner.pending_bots().await.unwrap().len(), 2);
    let mut person = e.open(&jo, g.group).await.unwrap();
    person
        .command([7; 16], Action::ApproveBot(build))
        .await
        .unwrap();
    person
        .command([8; 16], Action::ApproveBot(notes))
        .await
        .unwrap();
    owner.group_info().await.unwrap();
    let design = owner
        .command(
            [5; 16],
            Action::CreateChannel(Selection {
                name: "Design".into(),
                members: vec![g.owner, jo_id],
                bots: vec![build],
            }),
        )
        .await
        .unwrap()
        .unwrap();

    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    assert_eq!((bot.bot(), bot.owner()), (build, jo_id));
    let channels = bot.channel_list(None, 24).await.unwrap();
    assert_eq!(channels.items.len(), 2);
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    assert_eq!(other.channel_list(None, 24).await.unwrap().items.len(), 1);
    assert!(matches!(
        other.history(design, None).await,
        Err(Error::Denied)
    ));

    // A fresh runner reads the head first; only later mentions are live.
    let start = bot.mention_head().await.unwrap();
    let ask = person
        .prepare_mentioning(design, "Build, please run", vec![build])
        .unwrap();
    person
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let seen = bot.mentions(Some(start)).await.unwrap().rows;
    assert_eq!(seen.len(), 1);
    assert!(seen[0].cursor > start);
    assert_eq!(seen[0].row.message.id, ask.id());

    // The bot's reply mentions Notes, which must not invoke it.
    let reply = bot.prepare_reply(g.general, "Done", vec![notes]).unwrap();
    bot.transmit(&reply)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    assert!(other.mentions(None).await.unwrap().rows.is_empty());
    let history = person.history(g.general, None).await.unwrap();
    assert_eq!(history.rows[0].meta.as_ref().unwrap().bot, Some(build));
    let after = bot.mentions(Some(seen[0].cursor)).await.unwrap();
    assert!(after.rows.is_empty());
    assert_eq!(after.head, seen[0].cursor);

    // A lost acknowledgement is resolved by ID before any retry.
    let lost = bot.prepare_reply(g.general, "Again", vec![]).unwrap();
    // Send without reading the acknowledgement, as if it were lost.
    let _ = bot.transmit(&lost).await.unwrap();
    let unsent = bot.prepare_reply(g.general, "Never sent", vec![]).unwrap();
    drop(bot);
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    // The first socket's send may still be in flight; it commits at most once.
    let mut status = ReplyStatus::NotCommitted;
    for _ in 0..50 {
        status = bot.reply_status(&lost).await.unwrap();
        if status != ReplyStatus::NotCommitted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ReplyStatus::Committed(committed) = status else {
        panic!("the lost reply committed");
    };
    assert_eq!(committed.id, lost.id());
    assert_eq!(
        bot.reply_status(&unsent).await.unwrap(),
        ReplyStatus::NotCommitted
    );

    // Removal ends the live bot session at the next request.
    owner
        .command([6; 16], Action::RemoveBot(build))
        .await
        .unwrap();
    assert!(matches!(bot.mentions(None).await, Err(Error::Denied)));
    assert!(e.open_bot(&build_key, g.group).await.is_err());
    server.shutdown().await;
}

#[tokio::test]
async fn deleting_a_group_clears_its_bots_and_their_accounting() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo, build_key, notes_key) = (key(3), key(4), key(20), key(21));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let jo_id = store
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
    let mut owner = e.open(&mina, g.group).await.unwrap();
    // Mina's own bot is active at once; one registered for Jo waits.
    let build = owner
        .command(
            [3; 16],
            Action::RegisterBot {
                name: "Build".into(),
                key: build_key.public_key(),
                owner: g.owner,
            },
        )
        .await
        .unwrap()
        .unwrap();
    owner
        .command(
            [4; 16],
            Action::RegisterBot {
                name: "Notes".into(),
                key: notes_key.public_key(),
                owner: jo_id,
            },
        )
        .await
        .unwrap();
    let ask = owner
        .prepare_mentioning(g.general, "Build, please run", vec![build])
        .unwrap();
    owner
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    let reply = bot.prepare_reply(g.general, "Done", vec![]).unwrap();
    bot.transmit(&reply)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    drop(bot);
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner.command([5; 16], Action::DeleteGroup).await.unwrap();
    assert!(e.open_bot(&build_key, g.group).await.is_err());
    server.shutdown().await;

    let file = root
        .path()
        .join("spaces")
        .join(hex::encode(g.group))
        .join("space.sqlite");
    let db = rusqlite::Connection::open(file).unwrap();
    let count = |table: &str| -> i64 {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap_or(0)
    };
    for table in [
        "active_bots",
        "pending_bots",
        "channel_bots",
        "bot_receipts",
        "mentions",
        "message_meta",
        "messages",
    ] {
        assert_eq!(count(table), 0, "{table}");
    }
    drop(db);
    // Only the structural owner row remains counted as a person.
    let usage = Service::open(root.path()).unwrap().usage(g.group).unwrap();
    assert_eq!(usage.active_people, 1);
}
