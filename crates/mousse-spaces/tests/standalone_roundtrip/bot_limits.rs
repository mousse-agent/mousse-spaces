//! Bot limits on a self-hosted server: no Mousse ID, per-device keys only.
//! The bot's owner sets a limit, the server keeps it across a restart, a
//! reply naming a bot outside it posts and starts nothing, and nobody else
//! reads or changes it.
use super::*;
use spaces_core::rights::{AnswerRight, BotLimit};

#[tokio::test]
async fn a_bots_owner_limits_which_bots_its_replies_start() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo, build_key, notes_key) = (key(3), key(4), key(20), key(21));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let seed = store.session(g.group, &mina).unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        admin: false,
        key: jo.public_key(),
    };
    seed.apply([2; 16], 1, admit).unwrap();
    let as_jo = store.session(g.group, &jo).unwrap();
    let register = |op: u8, rev, name: &str, k: &SoftwareKey| {
        as_jo
            .apply(
                [op; 16],
                rev,
                Command::RegisterBot {
                    name: name.into(),
                    key: k.public_key(),
                },
            )
            .unwrap()
            .id
    };
    let build = register(3, 2, "Build", &build_key);
    let notes = register(4, 3, "Notes", &notes_key);
    for (op, rev, bot) in [(5u8, 4, build), (6, 5, notes)] {
        let right = AnswerRight {
            everyone: true,
            roles: vec![],
            people: vec![],
        };
        seed.apply([op; 16], rev, Command::SetAnswerRight { bot, right })
            .unwrap();
    }
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut person = e.open(&jo, g.group).await.unwrap();
    assert!(person.supports_bot_limits());
    let read = person.bot_limits().await.unwrap();
    assert_eq!((read.version, read.limits.len()), (0, 0));
    // Before any limit, Build's reply naming Notes starts Notes.
    let ask = person
        .prepare_mentioning(g.general, "Build, first", vec![build])
        .unwrap();
    person
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    let reply = bot.prepare_reply(g.general, "Notes?", vec![notes]).unwrap();
    bot.transmit_reply(&reply, Some(ask.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    let rows = other.mentions_with(None, true).await.unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ask.as_ref().unwrap().caller, build);
    let revision = person.revision().await.unwrap();
    // Build may start no bot. The Group revision stays.
    let set = person
        .prepare_command(
            [10; 16],
            Action::SetBotLimits {
                expected: 0,
                limits: vec![BotLimit {
                    bot: build,
                    may_ask: vec![],
                }],
            },
        )
        .unwrap();
    assert_eq!(person.set_bot_limits(&set).await, Ok(1));
    // Notes's waiting row is no longer delivered.
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    assert!(other
        .mentions_with(None, true)
        .await
        .unwrap()
        .rows
        .is_empty());
    // A lost answer is read back from the receipt, on a new connection.
    let mut person = e.open(&jo, g.group).await.unwrap();
    assert_eq!(person.bot_limits_status(&set).await, Ok(1));
    assert_eq!(person.revision().await.unwrap(), revision);
    // Mina neither reads Build's limit nor changes it.
    let mut owner = e.open(&mina, g.group).await.unwrap();
    let theirs = owner.bot_limits().await.unwrap();
    assert_eq!((theirs.version, theirs.limits.len()), (0, 0));
    let open = owner
        .prepare_command(
            [11; 16],
            Action::SetBotLimits {
                expected: 0,
                limits: vec![BotLimit {
                    bot: build,
                    may_ask: vec![notes],
                }],
            },
        )
        .unwrap();
    assert_eq!(owner.set_bot_limits(&open).await, Err(Error::Denied));

    // Jo asks Build; Build's reply names Notes, posts, and starts nothing.
    let mut person = e.open(&jo, g.group).await.unwrap();
    let ask = person
        .prepare_mentioning(g.general, "Build, please run", vec![build])
        .unwrap();
    person
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    let reply = bot.prepare_reply(g.general, "Notes?", vec![notes]).unwrap();
    bot.transmit_reply(&reply, Some(ask.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    assert!(other
        .mentions_with(None, true)
        .await
        .unwrap()
        .rows
        .is_empty());
    server.shutdown().await;

    // After a restart the limit is still there and still holds.
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut person = e.open(&jo, g.group).await.unwrap();
    let read = person.bot_limits().await.unwrap();
    assert_eq!(read.version, 1);
    assert_eq!(
        read.limits,
        vec![BotLimit {
            bot: build,
            may_ask: vec![]
        }]
    );
    let ask = person
        .prepare_mentioning(g.general, "Build, again", vec![build])
        .unwrap();
    person
        .transmit(&ask)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    let reply = bot.prepare_reply(g.general, "Notes?", vec![notes]).unwrap();
    bot.transmit_reply(&reply, Some(ask.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    assert!(other
        .mentions_with(None, true)
        .await
        .unwrap()
        .rows
        .is_empty());
    server.shutdown().await;
}
