//! Approvals against a real single-server Group (local authority): a member
//! asks the owner's personal bot in a private conversation, the owner's
//! card is drawn from verified reads, the bot's draft is asked of the
//! owner's desktop (this test plays it: it hears the event, reads the
//! context and supplies the words through the real calls), the owner
//! changes the words and allows them once, and the bot's reply is published with the server's
//! local receipt naming every reader, the bot and the epoch. A card whose
//! asker left is void.
//!
//! Written without a local build (owner directive); CI runs it.
use super::approvals::Approvals;
use super::authority::Authority;
use super::owner_stream::{ApprovalIo, BotSeat, OwnerIo};
use super::{connect, owner_ops, private};
use crate::{profile::Home, Enrollment, Operation, Profile};
use common::{key, serve};
use mousse_net_core::identity::SoftwareKey;
use serde_json::{json, Value};
use spaces_core::{Command, Id};
use spaces_store::Service;

#[path = "../../tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod common;

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

async fn first_handle(p: &mut Profile) -> String {
    let listed = call(p, Operation::List, json!({})).await.unwrap();
    listed["groups"][0]["groupId"].as_str().unwrap().to_owned()
}

/// Draw the card for `request` as the profile's engine does when a request
/// needs its owner (the same ports `groups.approvals.*` use). Returns the
/// draft job it announced: the card waits, unseen, for its words.
async fn propose(
    p: &mut Profile,
    handle: &str,
    group: Id,
    request: &str,
    secret: [u8; 32],
) -> String {
    let now = spaces_client::now().unwrap();
    let policy = owner_ops::group_policy(p, handle, now).await.ok();
    assert!(policy.is_some(), "the Group's policy state verifies");
    let seal = private::seal_key(&p.db, handle).unwrap();
    let entry = p.groups.iter().find(|g| g.handle == handle).unwrap();
    let Home::Private(server) = &entry.home else {
        unreachable!()
    };
    let bot_client = server
        .open_bot_owned(SoftwareKey::from_secret_bytes(&secret).unwrap(), group)
        .await
        .unwrap();
    let seat = BotSeat {
        key: SoftwareKey::from_secret_bytes(&secret).unwrap(),
        client: bot_client,
    };
    let mut client = connect(&p.groups, handle).await.unwrap();
    let authority = Authority::of_session(&mut client).await;
    assert!(matches!(authority, Authority::Local(_)), "{authority:?}");
    let general = owner_ops::general(&mut client).await.unwrap();
    let io = OwnerIo::new(&mut client, handle.to_owned(), seal, general, authority);
    let mut ports = ApprovalIo::new(io, vec![seat], Some(0), policy);
    let mut engine = Approvals::new(&mut ports);
    let drawn = engine.propose(request).await.unwrap();
    assert_eq!(drawn["state"], "nothing", "{drawn}");
    let events = engine.events();
    let needed: Vec<&Value> = events
        .iter()
        .filter(|e| e["ev"] == "groups.approvals.draft.needed")
        .collect();
    assert_eq!(needed.len(), 1, "{events:?}");
    // IDs only: never the question or any words.
    let keys: Vec<&String> = needed[0].as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 3, "{}", needed[0]);
    assert_eq!(needed[0]["groupId"], handle);
    for e in &events {
        assert!(
            !e.to_string().contains("launch") && !e.to_string().contains("menu"),
            "{e}"
        );
    }
    needed[0]["jobId"].as_str().unwrap().to_owned()
}

/// What the owner's desktop does for a draft job: read its context, and
/// supply the bot's words. Both through the profile's own calls.
async fn desktop_drafts(p: &mut Profile, job: &str, request: &str, bot: Id, text: &str) -> Value {
    let context = call(p, Operation::ApprovalsDraftContext, json!({"jobId": job}))
        .await
        .unwrap();
    assert_eq!(context["jobId"], job, "{context}");
    assert_eq!(context["requestId"], request, "{context}");
    assert_eq!(context["messageId"], request, "{context}");
    assert_eq!(context["bot"]["botId"], hex::encode(bot), "{context}");
    assert_eq!(context["bot"]["mousseBotId"], "bot-notes", "{context}");
    assert_eq!(
        context["bot"]["keyHash"].as_str().unwrap().len(),
        64,
        "{context}"
    );
    for k in [
        "questionVersion",
        "rightsVersion",
        "sourceVersion",
        "expires",
        "issued",
    ] {
        assert!(context.get(k).is_some(), "{k}: {context}");
    }
    let supplied = call(
        p,
        Operation::ApprovalsDraftSupply,
        json!({"jobId": job, "text": text}),
    )
    .await;
    assert_eq!(supplied, Ok(json!({})));
    // Supplied twice, the same answer, and nothing more.
    let again = call(
        p,
        Operation::ApprovalsDraftSupply,
        json!({"jobId": job, "text": text}),
    )
    .await;
    assert_eq!(again, Ok(json!({})));
    context
}

/// The owner admits a personal bot of theirs (`groups.personal.add`): its
/// sealed admission record and the server's rights version 1. Returns the
/// bot and the key the profile keeps for it.
pub(super) async fn admit_personal(
    p: &mut Profile,
    handle: &str,
    general: &str,
    name: &str,
) -> (Id, [u8; 32]) {
    let info = call(p, Operation::Info, json!({"groupId": handle}))
        .await
        .unwrap();
    let roster = call(p, Operation::PersonalList, json!({"groupId": handle}))
        .await
        .unwrap();
    let added = call(
        p,
        Operation::PersonalAdd,
        json!({"groupId": handle, "channelId": general, "mousseBotId": format!("bot-{name}"),
            "opId": format!("add-{name}"), "snapshotId": roster["snapshotId"],
            "rolesVersion": roster["rolesVersion"], "digest": "d".repeat(64),
            "admission": {"owner": info["myMemberId"], "name": name, "about": "",
                "skills": [], "grants": []}}),
    )
    .await;
    let bot_hex = added.as_ref().map(|a| a["botId"].clone());
    let bot: Id = bot_hex
        .ok()
        .and_then(|b| b.as_str().and_then(|s| hex::decode(s).ok()))
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| panic!("{added:?}"));
    let secret: [u8; 32] =
        p.db.query_row(
            "SELECT secret FROM bot_keys WHERE scope=? AND bot=?",
            rusqlite::params![handle, bot],
            |r| r.get(0),
        )
        .unwrap();
    (bot, secret)
}

/// The owner lets exactly `people` ask their personal bot, through
/// `groups.rights.save`: the next sealed record and rights version.
pub(super) async fn grant_answer(p: &mut Profile, handle: &str, bot: Id, op: &str, people: &[Id]) {
    grant(p, handle, bot, op, people, &["answer"]).await;
}

/// The owner gives exactly `people` these abilities of their personal bot.
pub(super) async fn grant(
    p: &mut Profile,
    handle: &str,
    bot: Id,
    op: &str,
    people: &[Id],
    abilities: &[&str],
) {
    let each: Vec<(&str, &[Id])> = abilities.iter().map(|a| (*a, people)).collect();
    grant_each(p, handle, bot, op, &each).await;
}

/// The owner saves their bot's rights, each ability to its own people
/// (`[]`: nobody named; the owner, "Only me", is never named for `answer`).
pub(super) async fn grant_each(
    p: &mut Profile,
    handle: &str,
    bot: Id,
    op: &str,
    abilities: &[(&str, &[Id])],
) {
    let read = call(
        p,
        Operation::RightsRead,
        json!({"groupId": handle, "botId": hex::encode(bot)}),
    )
    .await
    .unwrap();
    let to = |people: &[Id]| -> Vec<Value> {
        people
            .iter()
            .map(|m| json!({"kind": "person", "memberId": hex::encode(m)}))
            .collect()
    };
    // A personal bot's private answers are their own field (its holders),
    // never one of its abilities.
    let mut input = json!({"groupId": handle, "opId": op, "expectedVersion": read["version"],
        "botId": hex::encode(bot), "rolesVersion": read["rolesVersion"],
        "abilities": abilities.iter()
            .filter(|(a, _)| *a != "private_answers")
            .map(|(a, people)| json!({"abilityId": a, "version": 1, "to": to(people)}))
            .collect::<Vec<_>>()});
    if let Some((_, people)) = abilities.iter().find(|(a, _)| *a == "private_answers") {
        input["privateAnswers"] = json!(to(people));
    }
    let saved = call(p, Operation::RightsSave, input).await;
    assert!(saved.is_ok(), "{saved:?} {read}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_is_drawn_written_allowed_and_published_with_a_local_receipt() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    let mina_session = store.session(g.group, &key(3)).unwrap();
    let rev = |s: &spaces_store::Session<'_>| s.view().unwrap().revision;
    let jo = mina_session
        .apply(
            [2; 16],
            rev(&mina_session),
            Command::Admit {
                display: "Jo".into(),
                key: key(4).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;

    let open = |root: &tempfile::TempDir, id: u8, signer: u8| {
        #[cfg(unix)]
        common::protect(root.path(), 0o700);
        Profile::open(
            root.path(),
            [id; 16],
            endpoint.clone(),
            vec![Enrollment {
                group: g.group,
                signer: Box::new(key(signer)),
            }],
        )
        .unwrap()
    };
    let (mina_root, jo_root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut mina = open(&mina_root, 9, 3);
    let mut jo_p = open(&jo_root, 8, 4);
    let general = hex::encode(g.general);

    // Mina: the local genesis, a live watch, her seal key.
    let handle = first_handle(&mut mina).await;
    let watch = |h: &str| json!({"groupId": h, "channelIds": [general]}).to_string();
    let (_, _mina_watch) = super::watch(&mut mina, &watch(&handle)).await.unwrap();
    call(
        &mut mina,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();
    // Her personal bot, admitted; Jo may ask it, and have its private
    // answers, by her sealed grant.
    let (bot, secret) = admit_personal(&mut mina, &handle, &general, "notes").await;
    grant(
        &mut mina,
        &handle,
        bot,
        "grant-1",
        &[jo],
        &["answer", "private_answers"],
    )
    .await;
    // Jo asks Mina's bot in a private conversation.
    let jo_handle = first_handle(&mut jo_p).await;
    let (_, _jo_watch) = super::watch(&mut jo_p, &watch(&jo_handle)).await.unwrap();
    call(
        &mut jo_p,
        Operation::PrivateChannels,
        json!({"groupId": jo_handle}),
    )
    .await
    .unwrap();
    let ask = |op: &str, text: &str| {
        json!({"groupId": jo_handle, "channelId": general, "memberIds": [],
            "botIds": [hex::encode(bot)], "clientMessageId": op, "text": text,
            "mentions": [hex::encode(bot)], "audienceVersion": 1})
    };
    let started = call(
        &mut jo_p,
        Operation::PrivateStart,
        ask("q-1", "When is the launch?"),
    )
    .await
    .unwrap();
    let request = started["receipt"]["messageId"].as_str().unwrap().to_owned();
    let conversation = started["conversationId"].as_str().unwrap().to_owned();

    // The card, from verified reads only, waits unseen for its draft.
    let job = propose(&mut mina, &handle, g.group, &request, secret).await;
    let waiting = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(waiting["cards"].as_array().unwrap().is_empty(), "{waiting}");
    // A restart: the same profile opened again, no watch running. What the
    // runner does after the first version 2 hello announces the same job.
    let announced = json!({"ev": "groups.approvals.draft.needed", "groupId": handle, "jobId": job});
    let drafts = |events: Vec<Value>| -> Vec<Value> {
        events
            .into_iter()
            .filter(|e| e["ev"] == "groups.approvals.draft.needed")
            .collect()
    };
    drop(_mina_watch);
    drop(mina);
    let mut mina = open(&mina_root, 9, 3);
    mina.announce_drafts().await;
    assert_eq!(drafts(mina.take_events()), vec![announced.clone()]);
    // Her watch starts again: private methods (and so approvals and the
    // draft calls) are offered only while a verified watch runs.
    let (_, _mina_watch) = super::watch(&mut mina, &watch(&handle)).await.unwrap();
    mina.take_events();
    // A watch's full scan announces it again too, and a list.
    mina.raise_approvals(&handle, None).await;
    assert_eq!(drafts(mina.take_events()), vec![announced.clone()]);
    call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert_eq!(drafts(mina.take_events()), vec![announced]);
    // The owner's desktop is offered the draft calls in this Group.
    let features = call(&mut mina, Operation::Features, json!({"groupId": handle}))
        .await
        .unwrap();
    for name in [
        "groups.approvals.draft.context",
        "groups.approvals.draft.supply",
        "groups.approvals.draft.fail",
    ] {
        assert!(
            features["methods"]
                .as_array()
                .unwrap()
                .contains(&json!(name)),
            "{name} {features}"
        );
    }
    // Jo runs no personal bot here: never offered to her.
    let jo_features = call(
        &mut jo_p,
        Operation::Features,
        json!({"groupId": jo_handle}),
    )
    .await
    .unwrap();
    assert!(
        !jo_features.to_string().contains("groups.approvals.draft"),
        "{jo_features}"
    );
    // The desktop drafts; the card opens with those words, and nothing is sent.
    desktop_drafts(&mut mina, &job, &request, bot, "We launch soon.").await;
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    let card = listed["cards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["messageId"] == request.as_str())
        .unwrap_or_else(|| panic!("{listed}"))
        .clone();
    let drawn = card.clone();
    assert_eq!(card["state"], "open", "{card}");
    assert_eq!(card["text"], "We launch soon.", "{card}");
    assert_eq!(card["question"], "When is the launch?", "{card}");
    assert_eq!(card["askerId"], hex::encode(jo), "{card}");
    assert_eq!(card["botId"], hex::encode(bot), "{card}");
    assert_eq!(card["conversationId"], conversation, "{card}");
    let readers: Vec<&str> = card["audience"]["readers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["memberId"].as_str().unwrap())
        .collect();
    assert!(readers.contains(&hex::encode(jo).as_str()), "{card}");
    assert!(readers.contains(&hex::encode(g.owner).as_str()), "{card}");

    // The Group offers approvals now; the card is listed.
    let features = call(&mut mina, Operation::Features, json!({"groupId": handle}))
        .await
        .unwrap();
    assert!(
        features["methods"]
            .as_array()
            .unwrap()
            .contains(&json!("groups.approvals.decide")),
        "{features}"
    );
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    let card = listed["cards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["messageId"] == request.as_str())
        .unwrap_or_else(|| panic!("{listed}"))
        .clone();
    let approval = card["approvalId"].as_str().unwrap().to_owned();
    // Listing refreshes the card from verified reads: nothing changed since
    // it was drawn, so it is the same open card (else the list says what
    // changed, and a revise would be void).
    assert_eq!(card["state"], "open", "drawn {drawn}\nlisted {listed}");
    assert_eq!(
        card["approvalId"], drawn["approvalId"],
        "drawn {drawn}\nlisted {listed}"
    );
    // Unchanged by the refresh: the same digest the owner was shown.
    assert_eq!(
        card["digest"], drawn["digest"],
        "drawn {drawn}\nlisted {listed}"
    );

    // The owner writes the words, then allows them once.
    let revised = call(
        &mut mina,
        Operation::ApprovalsRevise,
        json!({"approvalId": approval, "opId": "rev-1", "digest": card["digest"],
            "text": "Thursday at nine."}),
    )
    .await
    .unwrap();
    assert_eq!(revised["text"], "Thursday at nine.", "{revised}");
    let decided = call(
        &mut mina,
        Operation::ApprovalsDecide,
        json!({"approvalId": revised["approvalId"], "opId": "dec-1",
            "digest": revised["digest"], "decision": "once"}),
    )
    .await
    .unwrap();
    assert_eq!(decided["state"], "sent", "{decided}");
    // The same decision again: the first result, nothing published twice.
    let again = call(
        &mut mina,
        Operation::ApprovalsDecide,
        json!({"approvalId": revised["approvalId"], "opId": "dec-1",
            "digest": revised["digest"], "decision": "once"}),
    )
    .await
    .unwrap();
    assert_eq!(again["state"], "sent", "{again}");

    // Jo reads the bot's reply, exactly the allowed words.
    let history = call(
        &mut jo_p,
        Operation::PrivateOpen,
        json!({"groupId": jo_handle, "conversationId": conversation}),
    )
    .await
    .unwrap();
    assert!(
        history.to_string().contains("Thursday at nine."),
        "{history}"
    );

    // Owner-only: Mina asks her own bot, alone with it. With her answer and
    // her own explicit private_answers grant, its supplied draft goes out
    // once with no decision, and is never shown as a card.
    grant_each(
        &mut mina,
        &handle,
        bot,
        "grant-2",
        // As desktop saves "Only me": the owner is never named for answer,
        // and named explicitly for private answers.
        &[
            ("answer", &[jo][..]),
            ("private_answers", &[jo, g.owner][..]),
        ],
    )
    .await;
    let mine = |op: &str, text: &str| {
        json!({"groupId": handle, "channelId": general, "memberIds": [],
            "botIds": [hex::encode(bot)], "clientMessageId": op, "text": text,
            "mentions": [hex::encode(bot)], "audienceVersion": 1})
    };
    let replies_with = |opened: &Value, words: &str| {
        opened["page"]["messages"]
            .as_array()
            .unwrap_or_else(|| panic!("{opened}"))
            .iter()
            .filter(|m| m.to_string().contains(words))
            .count()
    };
    let own = call(
        &mut mina,
        Operation::PrivateStart,
        mine("q-own", "What is on my list?"),
    )
    .await
    .unwrap();
    let own_request = own["receipt"]["messageId"].as_str().unwrap().to_owned();
    let own_conversation = own["conversationId"].as_str().unwrap().to_owned();
    let own_job = propose(&mut mina, &handle, g.group, &own_request, secret).await;
    // Supplied twice (desktop_drafts supplies again): published once.
    desktop_drafts(&mut mina, &own_job, &own_request, bot, "Milk and eggs.").await;
    let open_own = json!({"groupId": handle, "conversationId": own_conversation});
    let opened = call(&mut mina, Operation::PrivateOpen, open_own.clone())
        .await
        .unwrap();
    assert_eq!(replies_with(&opened, "Milk and eggs."), 1, "{opened}");
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(
        !listed.to_string().contains(&own_request),
        "never a card: {listed}"
    );
    let opened = call(&mut mina, Operation::PrivateOpen, open_own)
        .await
        .unwrap();
    assert_eq!(replies_with(&opened, "Milk and eggs."), 1, "{opened}");

    // A reader added before publication: no automatic release. Mina asks
    // alone again, then adds Jo before the draft is supplied.
    let alone = call(
        &mut mina,
        Operation::PrivateStart,
        mine("q-own-2", "And for Sunday?"),
    )
    .await
    .unwrap();
    let alone_request = alone["receipt"]["messageId"].as_str().unwrap().to_owned();
    let alone_conversation = alone["conversationId"].as_str().unwrap().to_owned();
    let first_job = propose(&mut mina, &handle, g.group, &alone_request, secret).await;
    let rows = call(
        &mut mina,
        Operation::PrivateList,
        json!({"groupId": handle, "channelId": general}),
    )
    .await
    .unwrap();
    let version = rows["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["conversationId"] == alone_conversation.as_str())
        .unwrap_or_else(|| panic!("{rows}"))["audience"]["version"]
        .clone();
    let added = call(
        &mut mina,
        Operation::PrivatePeople,
        json!({"groupId": handle, "conversationId": alone_conversation,
            "memberIds": [hex::encode(jo)], "botIds": [hex::encode(bot)],
            "opId": "people-1", "audienceVersion": version}),
    )
    .await;
    assert!(added.is_ok(), "{added:?}");
    // The old job is over; the card is drawn again as an ordinary one.
    let stale = call(
        &mut mina,
        Operation::ApprovalsDraftSupply,
        json!({"jobId": first_job, "text": "Pancakes."}),
    )
    .await;
    assert!(stale.is_err(), "{stale:?}");
    mina.take_events();
    call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    let redrawn: Vec<String> = mina
        .take_events()
        .into_iter()
        .filter(|e| e["ev"] == "groups.approvals.draft.needed")
        .map(|e| e["jobId"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(redrawn.len(), 1, "{redrawn:?}");
    assert_ne!(redrawn[0], first_job);
    desktop_drafts(&mut mina, &redrawn[0], &alone_request, bot, "Pancakes.").await;
    let open_alone = json!({"groupId": handle, "conversationId": alone_conversation});
    let opened = call(&mut mina, Operation::PrivateOpen, open_alone.clone())
        .await
        .unwrap();
    assert_eq!(replies_with(&opened, "Pancakes."), 0, "{opened}");
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    let waiting = listed["cards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["messageId"] == alone_request.as_str())
        .unwrap_or_else(|| panic!("the owner decides: {listed}"))
        .clone();
    assert_eq!(waiting["state"], "open", "{waiting}");
    assert_eq!(
        waiting["audience"]["readers"].as_array().unwrap().len(),
        2,
        "{waiting}"
    );
    let decided = call(
        &mut mina,
        Operation::ApprovalsDecide,
        json!({"approvalId": waiting["approvalId"], "opId": "dec-own",
            "digest": waiting["digest"], "decision": "once"}),
    )
    .await
    .unwrap();
    assert_eq!(decided["state"], "sent", "{decided}");
    let opened = call(&mut mina, Operation::PrivateOpen, open_alone)
        .await
        .unwrap();
    assert_eq!(replies_with(&opened, "Pancakes."), 1, "{opened}");

    // A second question; Jo then leaves the Group: that card is void.
    let second = call(
        &mut jo_p,
        Operation::PrivateStart,
        ask("q-2", "And the menu?"),
    )
    .await
    .unwrap();
    let request2 = second["receipt"]["messageId"].as_str().unwrap().to_owned();
    let job2 = propose(&mut mina, &handle, g.group, &request2, secret).await;
    desktop_drafts(&mut mina, &job2, &request2, bot, "Soup.").await;
    let listed2 = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    let card2 = listed2["cards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["messageId"] == request2.as_str())
        .unwrap_or_else(|| panic!("{listed2}"))
        .clone();
    assert_eq!(card2["state"], "open", "{card2}");
    let revision = call(&mut jo_p, Operation::Info, json!({"groupId": jo_handle}))
        .await
        .unwrap()["revision"]
        .clone();
    call(
        &mut jo_p,
        Operation::Leave,
        json!({"groupId": jo_handle, "opId": "leave-1", "expectedRevision": revision}),
    )
    .await
    .unwrap();
    let refused = call(
        &mut mina,
        Operation::ApprovalsDecide,
        json!({"approvalId": card2["approvalId"], "opId": "dec-2",
            "digest": card2["digest"], "decision": "once"}),
    )
    .await;
    assert_eq!(refused, Err("approval_void"));
    // The asker gone, no draft context is given for that card any more.
    let gone = call(
        &mut mina,
        Operation::ApprovalsDraftContext,
        json!({"jobId": job2}),
    )
    .await;
    assert!(gone.is_err(), "{gone:?}");

    drop(mina);
    drop(jo_p);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
