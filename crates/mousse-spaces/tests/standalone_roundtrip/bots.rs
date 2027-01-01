use super::{
    messages::{change, say, words},
    *,
};
use spaces_client::{messages::Post, BotClient, Client, ReplyStatus};
use spaces_core::{
    rights::AnswerRight,
    wire::{bots::Reply, change::State, messages::List},
    Selection,
};
use spaces_store::Extra;

/// An answer to the first words of `question`.
pub(super) fn to(question: Id) -> Reply {
    Reply {
        question,
        ..Default::default()
    }
}

/// Let everyone ask `bot`: the signed `bot.right` setting an editor saves.
fn everyone(bot: Id) -> Action {
    Action::SetAnswerRight {
        bot,
        right: AnswerRight {
            everyone: true,
            roles: vec![],
            people: vec![],
        },
    }
}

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

    // Every bot reply answers someone who may ask: here, anyone.
    owner.command([9; 16], everyone(build)).await.unwrap();
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    assert_eq!((bot.bot(), bot.owner()), (build, jo_id));
    let channels = bot.channel_list(None, 24).await.unwrap();
    assert_eq!(channels.items.len(), 2);
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    assert_eq!(other.channel_list(None, 24).await.unwrap().items.len(), 1);
    let elsewhere = other.history(&newest(design)).await;
    assert!(matches!(elsewhere, Err(Error::Denied)));

    // A fresh runner reads the head first; only later mentions are live.
    let start = bot.mention_head().await.unwrap();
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
    let seen = bot.mentions(start.clone(), None, false).await.unwrap();
    let (done, seen) = (seen.place(&seen.rows[0]), seen.rows);
    assert_eq!(seen.len(), 1);
    assert!(seen[0].cursor > start.cursor);
    assert_eq!(seen[0].post.id(), ask.id());

    // A reply where nobody asked is denied, even with the right saved.
    let unasked = bot.prepare_reply(design, "Unasked", vec![], None).unwrap();
    let sent = bot.transmit(&unasked, &to(ask.id())).await.unwrap();
    assert_eq!(sent.acknowledge().await.err(), Some(Error::Denied));
    // A refused send ends that socket; the runner logs in again.
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    // The bot's reply mentions Notes, which invokes it under Jo's message;
    // a reader that does not ask for bots' mentions never sees it.
    let reply = bot
        .prepare_reply(g.general, "Done", vec![notes], None)
        .unwrap();
    bot.transmit(&reply, &to(ask.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut other = e.open_bot(&notes_key, g.group).await.unwrap();
    assert!(other
        .mentions(0, None, false)
        .await
        .unwrap()
        .rows
        .is_empty());
    let asked = other.mentions(0, None, true).await.unwrap().rows;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].post.id(), reply.id());
    assert_eq!(asked[0].post.wrote.bot, Some(build));
    let root = asked[0].root.as_ref().unwrap();
    assert_eq!((root.id(), root.wrote.member), (ask.id(), jo_id));
    // Read again from the start: the same row and cursor.
    let again = other.mentions(0, None, true).await.unwrap().rows;
    assert_eq!(again[0].cursor, asked[0].cursor);

    let page = person.list(&newest(g.general)).await.unwrap();
    assert_eq!(page.posts.last().unwrap().wrote.bot, Some(build));
    let after = bot.mentions(done, None, false).await.unwrap();
    assert!(after.rows.is_empty());
    // The head counts Notes's invocation too.
    assert_eq!(after.head.cursor, again[0].cursor);

    // A reply that names Notes, rebuilt from its outline after a lost
    // acknowledgement, keeps its mentions and invokes Notes once.
    let ask2 = person
        .prepare_mentioning(g.general, "Build, once more", vec![build])
        .unwrap();
    person
        .transmit(&ask2)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let relay = bot
        .prepare_reply(g.general, "Notes?", vec![notes], None)
        .unwrap();
    let outline = relay.outline().encode();
    let _ = bot.transmit(&relay, &to(ask2.id())).await.unwrap();
    drop(bot);
    let mut bot = e.open_bot(&build_key, g.group).await.unwrap();
    let outline = spaces_client::Outline::decode(&outline).unwrap();
    let rebuilt = bot.rebuild_reply(outline, g.general, "Notes?").unwrap();
    assert_eq!(rebuilt.id(), relay.id());
    assert_eq!(rebuilt.mentions(), [notes]);
    let mut status = ReplyStatus::NotCommitted;
    for _ in 0..50 {
        status = bot.reply_status(&rebuilt).await.unwrap();
        if status != ReplyStatus::NotCommitted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ReplyStatus::Committed(first) = status else {
        panic!("the relayed reply committed");
    };
    let resent = bot
        .transmit(&rebuilt, &to(ask2.id()))
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert_eq!(resent, first);
    let asked = other.mentions(0, None, true).await.unwrap().rows;
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[1].root.as_ref().unwrap().id(), ask2.id());

    // A lost acknowledgement is resolved by ID before any retry.
    let lost = bot.prepare_reply(g.general, "Again", vec![], None).unwrap();
    let more = Reply {
        first: Some(reply.id()),
        ..to(ask.id())
    };
    // Send without reading the acknowledgement, as if it were lost.
    let _ = bot.transmit(&lost, &more).await.unwrap();
    let unsent = bot
        .prepare_reply(g.general, "Never sent", vec![], None)
        .unwrap();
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
    assert!(matches!(
        bot.mentions(0, None, false).await,
        Err(Error::Denied)
    ));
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
    // Mina's Calc, which Build's reply invokes.
    let calc = owner
        .command(
            [7; 16],
            Action::RegisterBot {
                name: "Calc".into(),
                key: key(22).public_key(),
                owner: g.owner,
            },
        )
        .await
        .unwrap()
        .unwrap();
    owner.command([6; 16], everyone(build)).await.unwrap();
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
    let reply = bot
        .prepare_reply(g.general, "Done", vec![calc], None)
        .unwrap();
    bot.transmit(&reply, &to(ask.id()))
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
        "message_questions",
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

/// A Group with Mina's own active bot and one day of retention, and a
/// helper that commits a message locally at a chosen server time.
fn retained_group(root: &Path, mina: &SoftwareKey, bot_key: &SoftwareKey) -> (Id, Id, Id, Id, u64) {
    let now = now().unwrap();
    let mut store = Service::open(root).unwrap();
    let g = store.create(mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, mina).unwrap();
    let bot = local
        .apply(
            [2; 16],
            1,
            Command::RegisterBot {
                name: "Build".into(),
                key: bot_key.public_key(),
            },
        )
        .unwrap()
        .id;
    local
        .apply([3; 16], 2, Command::SetRetention { days: 1, now })
        .unwrap();
    (g.group, g.general, g.owner, bot, now)
}

/// Sign a message in (group, channel, member), with an optional
/// annotation of (mentions, bot), at `created`.
fn signed_at(
    k: &SoftwareKey,
    (group, channel, member): (Id, Id, Id),
    id: u8,
    created: u64,
    (mentions, bot): (Vec<Id>, Option<Id>),
) -> (Vec<u8>, Option<Vec<u8>>) {
    let signed = spaces_core::wire::Message {
        group,
        channel,
        id: [id; 16],
        member,
        author: k.public_key(),
        created,
        text: "Hello".into(),
    }
    .signed(k)
    .unwrap();
    let meta = (!mentions.is_empty() || bot.is_some()).then(|| {
        spaces_core::wire::Meta::for_message(&signed, mentions, bot)
            .unwrap()
            .signed_with(k)
            .unwrap()
    });
    (signed, meta)
}

#[tokio::test]
async fn bot_history_and_mentions_start_after_the_retention_floor() {
    let root = tempfile::tempdir().unwrap();
    let (mina, bot_key) = (key(3), key(20));
    let (group, general, owner, bot, now) = retained_group(root.path(), &mina, &bot_key);
    let old = now - 3 * 86_400_000;
    let store = Service::open(root.path()).unwrap();
    let local = store.session(group, &mina).unwrap();
    // An expired mention, hidden but not yet purged, then a fresh message
    // that purges it.
    let (signed, meta) = signed_at(&mina, (group, general, owner), 10, old, (vec![bot], None));
    local.send_with(&signed, meta.as_deref(), old).unwrap();
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut b = e.open_bot(&bot_key, group).await.unwrap();
    // The expired mention never reaches the bot, even before a purge.
    assert!(b.mentions(0, None, false).await.unwrap().rows.is_empty());
    let mut person = e.open(&mina, group).await.unwrap();
    let fresh = person.prepare(general, "Fresh").unwrap();
    person
        .transmit(&fresh)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    // Seq 1 is purged and seq 2 kept: the bot reads a page after the floor.
    let page = b.history(&newest(general)).await.unwrap();
    assert_eq!(page.floor, 1);
    assert_eq!(page.posts.iter().map(|r| r.seq).collect::<Vec<_>>(), [2]);
    server.shutdown().await;
}

#[tokio::test]
async fn a_purged_bot_reply_retried_exactly_returns_its_receipt() {
    let root = tempfile::tempdir().unwrap();
    let (mina, bot_key) = (key(3), key(20));
    let (group, general, owner, bot, now) = retained_group(root.path(), &mina, &bot_key);
    let old = now - 3 * 86_400_000;
    let store = Service::open(root.path()).unwrap();
    // Mina lets everyone ask the bot and asks it; the bot answers her.
    let local = store.session(group, &mina).unwrap();
    local
        .apply(
            [4; 16],
            3,
            Command::SetAnswerRight {
                bot,
                right: AnswerRight {
                    everyone: true,
                    roles: vec![],
                    people: vec![],
                },
            },
        )
        .unwrap();
    let (ask, ask_meta) = signed_at(&mina, (group, general, owner), 10, old, (vec![bot], None));
    local.send_with(&ask, ask_meta.as_deref(), old).unwrap();
    let as_bot = store.session(group, &bot_key).unwrap();
    let (signed, meta) = signed_at(
        &bot_key,
        (group, general, owner),
        11,
        old,
        (vec![], Some(bot)),
    );
    let reply = |now| {
        let meta = meta.as_deref().unwrap();
        as_bot.send_reply(&signed, meta, Extra::default(), &to([10; 16]), None, now)
    };
    let first = reply(old).unwrap();
    // A later message purges the bot's reply, its annotation and the ask.
    let (fresh, _) = signed_at(&mina, (group, general, owner), 12, now, (vec![], None));
    local.send_with(&fresh, None, now).unwrap();
    let page = local.listing(&newest(general), ROOM, now).unwrap();
    assert_eq!(page.floor, 2);
    // The exact retry is answered from the preserved receipt.
    let again = reply(now).unwrap();
    assert_eq!((again.seq, again.committed), (first.seq, first.committed));
}

/// A saved outbox record whose annotation is replaced by one signed by `k`
/// with these mentions, without the writer's bound of 32.
fn with_mentions(record: &[u8], k: &SoftwareKey, mentions: &[Id]) -> Vec<u8> {
    use mousse_net_core::relay_hosted::records::SignedEnvelope;
    use spaces_core::wire::{bytes, key as public, pack, text, Fields, Message, Value::*};
    let mut f = Fields::decode(record).unwrap();
    let server = f.bytes(1).unwrap();
    let signed = f.bytes(2).unwrap();
    let (m, digest) = Message::verify(&signed).unwrap();
    let ids = mentions.iter().map(|id| Bytes(id.to_vec())).collect();
    let record = pack(vec![
        (1, text("mousse-spaces-message-meta-v1")),
        (2, Uint(1)),
        (3, bytes(&m.group)),
        (4, bytes(&m.channel)),
        (5, bytes(&m.id)),
        (6, bytes(&digest)),
        (7, public(m.author)),
        (8, Array(ids)),
    ]);
    let signature = k.sign_raw(&record);
    let meta = SignedEnvelope { record, signature }.encode();
    pack(vec![
        (1, Bytes(server)),
        (2, Bytes(signed)),
        (3, Bytes(meta)),
    ])
}

#[tokio::test]
async fn a_saved_draft_over_32_mentions_is_refused_before_sending() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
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
    let mut person = e.open(&jo, g.group).await.unwrap();
    // Jo's own 32 bots, active at once.
    let mut bots = Vec::new();
    for n in 0..32u8 {
        let action = Action::RegisterBot {
            name: format!("Bot {n}"),
            key: key(100 + n).public_key(),
            owner: jo_id,
        };
        bots.push(person.command([40 + n; 16], action).await.unwrap().unwrap());
    }
    let mut over = bots.clone();
    over.sort_unstable();
    over.push([0xff; 16]);

    // A person's saved draft: 32 mentions restore and send.
    let draft = person
        .prepare_mentioning(g.general, "ask", bots.clone())
        .unwrap();
    let restored = person
        .restore_draft(&draft.record(), g.general, "ask")
        .unwrap();
    person
        .transmit(&restored)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    // 33 are refused locally, as before readers were relaxed, from memory
    // and from a saved file, and nothing reaches the server.
    let draft = person.prepare(g.general, "too many").unwrap();
    let record = with_mentions(&draft.record(), &jo, &over);
    assert!(matches!(
        person.restore_draft(&record, g.general, "too many"),
        Err(Error::Invalid)
    ));
    let file = root.path().join("outbox-draft");
    std::fs::write(&file, &record).unwrap();
    assert!(matches!(Draft::load(&file), Err(Error::Invalid)));
    assert_eq!(person.list(&newest(g.general)).await.unwrap().head, 1);
    server.shutdown().await;
}

/// Jo's Group with two bots of hers that everybody may ask: Build and Notes.
struct Asked {
    server: Running,
    group: Id,
    general: Id,
    bots: [Id; 2],
}

impl Asked {
    const KEYS: [u8; 2] = [20, 21];

    async fn start(root: &Path) -> Self {
        let jo = key(4);
        let mut store = Service::open(root).unwrap();
        let g = store.create(&jo, [1; 16], "Atlas", "Jo").unwrap();
        drop(store);
        let server = Keys::generate().start(root).await;
        let mut client = server.endpoint.open(&jo, g.group).await.unwrap();
        let mut bots = [[0; 16]; 2];
        for (n, bot) in bots.iter_mut().enumerate() {
            let register = Action::RegisterBot {
                name: format!("Bot {n}"),
                key: key(Self::KEYS[n]).public_key(),
                owner: g.owner,
            };
            let id = client.command([10 + n as u8; 16], register).await;
            *bot = id.unwrap().unwrap();
            let right = client.command([20 + n as u8; 16], everyone(*bot)).await;
            right.unwrap();
        }
        Self {
            server,
            group: g.group,
            general: g.general,
            bots,
        }
    }

    async fn bot(&self, n: usize) -> BotClient<'static> {
        let endpoint = &self.server.endpoint;
        let bot = endpoint.open_bot_owned(key(Self::KEYS[n]), self.group);
        bot.await.unwrap()
    }

    /// Jo asks a bot, in the replies to `parent` if there is one.
    async fn ask(&self, jo: &mut Client<'_>, n: usize, text: &str, parent: Option<Id>) -> Post {
        let draft = jo.prepare_mentioning(self.general, text, vec![self.bots[n]]);
        let draft = jo.in_context(draft.unwrap(), parent, false, vec![], None);
        let draft = draft.unwrap();
        let sent = jo.transmit(&draft).await.unwrap();
        sent.acknowledge().await.unwrap();
        let (_, mut found) = jo.posts(self.general, &[draft.id()]).await.unwrap();
        found.remove(0)
    }

    /// Jo gives a question other words that still ask the bot.
    async fn reword(&self, jo: &mut Client<'_>, n: usize, post: &Post, text: &str) -> Post {
        let words = spaces_core::wire::change::Words {
            seen: post.version(),
            bots: vec![self.bots[n]],
            ..Default::default()
        };
        change(jo, post, State::Words(words), text).await
    }

    /// A reply of a bot over a connection of its own: a refusal ends one.
    async fn reply(&self, n: usize, text: &str, asks: Vec<Id>, to: &Reply) -> Result<Id, Error> {
        self.reply_in(n, text, asks, to, None).await
    }

    async fn reply_in(
        &self,
        n: usize,
        text: &str,
        asks: Vec<Id>,
        to: &Reply,
        parent: Option<Id>,
    ) -> Result<Id, Error> {
        let mut bot = self.bot(n).await;
        let draft = bot.prepare_reply(self.general, text, asks, parent)?;
        bot.transmit(&draft, to).await?.acknowledge().await?;
        Ok(draft.id())
    }

    async fn check(&self, n: usize, on: &Reply) -> Result<(), Error> {
        self.bot(n).await.check(self.general, on).await
    }
}

fn version(question: Id, version: Option<Id>) -> Reply {
    Reply {
        version,
        ..to(question)
    }
}

#[tokio::test]
async fn a_bot_answers_a_question_only_as_it_stands() {
    let root = tempfile::tempdir().unwrap();
    let g = Asked::start(root.path()).await;
    let jo = key(4);
    let mut jo = g.server.endpoint.open(&jo, g.group).await.unwrap();
    let first = g.ask(&mut jo, 0, "Print the poster", None).await;
    let seen = g.bot(0).await.mentions(0, None, false).await.unwrap().rows;
    assert_eq!(
        (words(&seen[0].post), seen[0].version()),
        ("Print the poster", None)
    );

    // Other words while it works: neither its act nor its answer is taken.
    let second = g.reword(&mut jo, 0, &first, "Print two posters").await;
    let old = to(first.id());
    assert_eq!(g.check(0, &old).await, Err(Error::QuestionChanged));
    let refused = g.reply(0, "Printed one", vec![], &old).await;
    assert_eq!(refused, Err(Error::QuestionChanged));

    // The same row has the new words. What passed the check before is taken,
    // also when the words change once more.
    let again = g.bot(0).await.mentions(0, None, false).await.unwrap().rows;
    assert_eq!(again.len(), 1);
    assert_eq!(
        (again[0].cursor, words(&again[0].post)),
        (seen[0].cursor, "Print two posters")
    );
    assert_eq!(
        (again[0].version(), again[0].answered),
        (second.version(), false)
    );
    let new = version(first.id(), again[0].version());
    g.check(0, &new).await.unwrap();
    g.reword(&mut jo, 0, &second, "Print three posters").await;
    let answer = g.reply(0, "Printed two", vec![], &new).await.unwrap();

    // Everybody hears that the question changed since, and a second answer
    // is none.
    let page = g.bot(0).await.history(&newest(g.general)).await.unwrap();
    let answer = page.posts.iter().find(|p| p.id() == answer).unwrap();
    let question = answer.question.unwrap();
    assert_eq!((question.message, question.changed), (first.id(), true));
    let now = g.bot(0).await.mentions(0, None, false).await.unwrap().rows;
    assert!(now[0].answered);
    let on = version(first.id(), now[0].version());
    let twice = g.reply(0, "Printed", vec![], &on).await;
    assert_eq!(twice, Err(Error::QuestionAnswered));
    g.server.shutdown().await;
}

#[tokio::test]
async fn a_bot_asked_in_replies_answers_there_and_not_once_it_is_removed() {
    let root = tempfile::tempdir().unwrap();
    let g = Asked::start(root.path()).await;
    let jo = key(4);
    let mut jo = g.server.endpoint.open(&jo, g.group).await.unwrap();
    let topic = say(&mut jo, g.general, "The poster", None).await;
    let question = g.ask(&mut jo, 0, "Is it printed?", Some(topic.id())).await;
    let asked = g.bot(0).await.mentions(0, None, false).await.unwrap();
    let (done, asked) = (asked.place(&asked.rows[0]), asked.rows);
    assert_eq!(asked[0].post.parent, Some(topic.id()));
    // An answer in the main list to a question that stands elsewhere.
    let on = to(question.id());
    assert_eq!(g.reply(0, "Yes", vec![], &on).await, Err(Error::Request));
    let answer = g
        .reply_in(0, "Yes", vec![], &on, Some(topic.id()))
        .await
        .unwrap();
    let replies = List {
        parent: Some(topic.id()),
        ..newest(g.general)
    };
    let page = g.bot(0).await.history(&replies).await.unwrap();
    let ids: Vec<Id> = page.posts.iter().map(Post::id).collect();
    assert_eq!(ids, [question.id(), answer]);

    let gone = g
        .ask(&mut jo, 0, "And the other one?", Some(topic.id()))
        .await;
    change(&mut jo, &gone, State::Removed, "").await;
    let on = to(gone.id());
    assert_eq!(g.check(0, &on).await, Err(Error::QuestionRemoved));
    let late = g.reply_in(0, "No", vec![], &on, Some(topic.id())).await;
    assert_eq!(late, Err(Error::QuestionRemoved));
    let left = g.bot(0).await.mentions(done, None, false).await.unwrap();
    assert!(left.rows.is_empty() && left.head.cursor > asked[0].cursor);
    g.server.shutdown().await;
}

#[tokio::test]
async fn a_bot_asked_by_a_bot_is_bound_to_the_words_of_the_person() {
    let root = tempfile::tempdir().unwrap();
    let g = Asked::start(root.path()).await;
    let jo = key(4);
    let mut jo = g.server.endpoint.open(&jo, g.group).await.unwrap();
    let root = g.ask(&mut jo, 0, "Order paper", None).await;
    let root = g.reword(&mut jo, 0, &root, "Order red paper").await;
    let on = version(root.id(), root.version());
    let asking = g
        .reply(0, "Which red?", vec![g.bots[1]], &on)
        .await
        .unwrap();
    let asked = g.bot(1).await.mentions(0, None, true).await.unwrap().rows;
    assert_eq!((asked.len(), asked[0].post.id()), (1, asking));
    let first = asked[0].root.as_ref().unwrap();
    assert_eq!(
        (words(first), asked[0].version()),
        ("Order red paper", root.version())
    );

    // What the person asked changes: the bot that was asked last stops too,
    // and reads the new words with the same row.
    let on = version(asking, asked[0].version());
    g.check(1, &on).await.unwrap();
    let blue = g.reword(&mut jo, 0, &root, "Order blue paper").await;
    assert_eq!(g.check(1, &on).await, Err(Error::QuestionChanged));
    let again = g.bot(1).await.mentions(0, None, true).await.unwrap().rows;
    assert_eq!((again.len(), again[0].version()), (1, blue.version()));
    // The reply that asked it goes, and it with it.
    let (_, mut found) = jo.posts(g.general, &[asking]).await.unwrap();
    change(&mut jo, &found.remove(0), State::Removed, "").await;
    let on = version(asking, blue.version());
    assert_eq!(g.check(1, &on).await, Err(Error::QuestionRemoved));
    assert!(g
        .bot(1)
        .await
        .mentions(0, None, true)
        .await
        .unwrap()
        .rows
        .is_empty());
    g.server.shutdown().await;
}
