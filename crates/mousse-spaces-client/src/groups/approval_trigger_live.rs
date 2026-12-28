//! The approval card trigger against a real single-server Group: a request
//! to the owner's personal bot raises one card, once, also across a
//! restart; a request whose asker left, or who may no longer ask the bot,
//! raises none.
//!
//! Written without a local build (owner directive); CI runs it.
use crate::{Enrollment, Operation, Profile};
use common::{key, serve};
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

fn cards(listed: &Value) -> Vec<String> {
    listed["cards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["messageId"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_raises_one_card_once_and_never_for_a_stale_or_unallowed_asker() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    let mina_session = store.session(g.group, &key(3)).unwrap();
    let rev = |s: &spaces_store::Session<'_>| s.view().unwrap().revision;
    let admit = |op: u8, name: &str, signer: u8| {
        mina_session
            .apply(
                [op; 16],
                rev(&mina_session),
                Command::Admit {
                    display: name.into(),
                    key: key(signer).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id
    };
    let jo = admit(2, "Jo", 4);
    let sam = admit(3, "Sam", 5);
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;

    let open = |root: &std::path::Path, id: u8, signer: u8| {
        Profile::open(
            root,
            [id; 16],
            endpoint.clone(),
            vec![Enrollment {
                group: g.group,
                signer: Box::new(key(signer)),
            }],
        )
        .unwrap()
    };
    let roots: Vec<tempfile::TempDir> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    #[cfg(unix)]
    for r in &roots {
        common::protect(r.path(), 0o700);
    }
    let general = hex::encode(g.general);
    let watch = |h: &str| json!({"groupId": h, "channelIds": [general]}).to_string();

    let mut mina = open(roots[0].path(), 9, 3);
    let handle = first_handle(&mut mina).await;
    let (_, _mina_watch) = super::watch(&mut mina, &watch(&handle)).await.unwrap();
    call(
        &mut mina,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();

    // Her personal bot, admitted; Jo and Sam may ask it by her sealed grant.
    let (bot, _) =
        super::approvals_live::admit_personal(&mut mina, &handle, &general, "notes").await;
    super::approvals_live::grant_answer(&mut mina, &handle, bot, "grant-1", &[jo, sam]).await;

    // A member asks Mina's bot in a new private conversation.
    async fn ask(p: &mut Profile, general: &str, bot: Id, op: &str, text: &str) -> String {
        let h = first_handle(p).await;
        let (_, _w) = super::watch(
            p,
            &json!({"groupId": h, "channelIds": [general]}).to_string(),
        )
        .await
        .unwrap();
        call(p, Operation::PrivateChannels, json!({"groupId": h}))
            .await
            .unwrap();
        let started = call(
            p,
            Operation::PrivateStart,
            json!({"groupId": h, "channelId": general, "memberIds": [],
                "botIds": [hex::encode(bot)], "clientMessageId": op, "text": text,
                "mentions": [hex::encode(bot)], "audienceVersion": 1}),
        )
        .await
        .unwrap();
        started["receipt"]["messageId"].as_str().unwrap().to_owned()
    }
    let mut jo_p = open(roots[1].path(), 8, 4);
    let first = ask(&mut jo_p, &general, bot, "q-1", "When is the launch?").await;

    // Raised once: one card, and a second scan raises nothing more.
    assert_eq!(mina.raise_approvals(&handle, None).await, 1);
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert_eq!(cards(&listed), vec![first.clone()], "{listed}");

    // A restart: the same profile, opened again. Nothing is raised twice.
    drop(_mina_watch);
    drop(mina);
    let mut mina = open(roots[0].path(), 9, 3);
    assert_eq!(first_handle(&mut mina).await, handle);
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert_eq!(cards(&listed), vec![first.clone()], "{listed}");

    // A permission change between the reply and the raise: Sam asks, then
    // loses the right to ask the bot. No card.
    let mut sam_p = open(roots[2].path(), 7, 5);
    let second = ask(&mut sam_p, &general, bot, "q-2", "And the menu?").await;
    // Mina saves her bot's rights again without Sam (her sealed record).
    super::approvals_live::grant_answer(&mut mina, &handle, bot, "grant-2", &[jo]).await;
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(!cards(&listed).contains(&second), "{listed}");
    // Settled for good: scanned again, it raises nothing.
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);

    // A stale request: Jo asks again, then leaves before the raise. No card.
    let third = ask(&mut jo_p, &general, bot, "q-3", "Is it open late?").await;
    let jo_handle = first_handle(&mut jo_p).await;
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
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(!cards(&listed).contains(&third), "{listed}");

    drop(mina);
    drop(jo_p);
    drop(sam_p);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// The draft jobs `p` announced since its events were last taken.
fn jobs(p: &mut Profile) -> Vec<String> {
    p.take_events()
        .into_iter()
        .filter(|e| e["ev"] == "groups.approvals.draft.needed")
        .map(|e| e["jobId"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_asking_their_bot_alone_is_raised_by_the_trigger_and_published_once() {
    let data = tempfile::tempdir().unwrap();
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    let mina_session = store.session(g.group, &key(3)).unwrap();
    let jo = mina_session
        .apply(
            [2; 16],
            mina_session.view().unwrap().revision,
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
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut mina = Profile::open(
        root.path(),
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();
    let general = hex::encode(g.general);
    let handle = first_handle(&mut mina).await;
    let (_, _mina_watch) = super::watch(
        &mut mina,
        &json!({"groupId": handle, "channelIds": [general]}).to_string(),
    )
    .await
    .unwrap();
    call(
        &mut mina,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();
    let (bot, _) =
        super::approvals_live::admit_personal(&mut mina, &handle, &general, "notes").await;
    // As desktop saves "Only me": answer to nobody (the owner is implicit),
    // private answers to the owner by name.
    super::approvals_live::grant_each(
        &mut mina,
        &handle,
        bot,
        "grant-1",
        &[
            ("answer", &[] as &[Id]),
            ("private_answers", &[g.owner][..]),
        ],
    )
    .await;
    let start = |op: &str, text: &str, members: Vec<String>| {
        json!({"groupId": handle, "channelId": general, "memberIds": members,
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

    // Mina asks her bot, alone with it: the trigger raises it, once.
    let own = call(
        &mut mina,
        Operation::PrivateStart,
        start("q-own", "What is on my list?", vec![]),
    )
    .await
    .unwrap();
    let request = own["receipt"]["messageId"].as_str().unwrap().to_owned();
    let conversation = own["conversationId"].as_str().unwrap().to_owned();
    jobs(&mut mina);
    assert_eq!(mina.raise_approvals(&handle, None).await, 1);
    let raised = jobs(&mut mina);
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    // The desktop drafts; it goes out once, with no decision.
    let context = call(
        &mut mina,
        Operation::ApprovalsDraftContext,
        json!({"jobId": raised[0]}),
    )
    .await
    .unwrap();
    assert_eq!(context["requestId"], request.as_str(), "{context}");
    for _ in 0..2 {
        let supplied = call(
            &mut mina,
            Operation::ApprovalsDraftSupply,
            json!({"jobId": raised[0], "text": "Milk and eggs."}),
        )
        .await;
        assert_eq!(supplied, Ok(json!({})));
    }
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let open_own = json!({"groupId": handle, "conversationId": conversation});
    let opened = call(&mut mina, Operation::PrivateOpen, open_own)
        .await
        .unwrap();
    assert_eq!(replies_with(&opened, "Milk and eggs."), 1, "{opened}");
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(cards(&listed).is_empty(), "{listed}");

    // Her reply where Jo also reads: never raised as owner-only. (Jo's
    // device enrolled first, so the conversation can be sealed to her.)
    let jo_root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(jo_root.path(), 0o700);
    let mut jo_p = Profile::open(
        jo_root.path(),
        [8; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(4)),
        }],
    )
    .unwrap();
    let jo_handle = first_handle(&mut jo_p).await;
    // Private calls need a verified watch running in that profile.
    let (_, _jo_watch) = super::watch(
        &mut jo_p,
        &json!({"groupId": jo_handle, "channelIds": [general]}).to_string(),
    )
    .await
    .unwrap();
    call(
        &mut jo_p,
        Operation::PrivateChannels,
        json!({"groupId": jo_handle}),
    )
    .await
    .unwrap();
    let shared = call(
        &mut mina,
        Operation::PrivateStart,
        start("q-shared", "Shall we meet?", vec![hex::encode(jo)]),
    )
    .await
    .unwrap();
    let shared_request = shared["receipt"]["messageId"].as_str().unwrap().to_owned();
    jobs(&mut mina);
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    assert!(jobs(&mut mina).is_empty());
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(!cards(&listed).contains(&shared_request), "{listed}");
    assert!(jobs(&mut mina).is_empty());

    // Her message in the channel: never raised.
    let sent = call(
        &mut mina,
        Operation::Send,
        json!({"groupId": handle, "channelId": general,
            "clientMessageId": hex::encode([8; 16]), "text": "Opening at nine.",
            "mentions": [hex::encode(bot)]}),
    )
    .await;
    assert!(sent.is_ok(), "{sent:?}");
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    assert!(jobs(&mut mina).is_empty());

    // Private answers to nobody: she may still ask, but no draft is asked
    // and nothing goes out without her decision.
    super::approvals_live::grant_each(
        &mut mina,
        &handle,
        bot,
        "grant-2",
        &[("answer", &[] as &[Id]), ("private_answers", &[] as &[Id])],
    )
    .await;
    let quiet = call(
        &mut mina,
        Operation::PrivateStart,
        start("q-quiet", "Anything for Monday?", vec![]),
    )
    .await
    .unwrap();
    let quiet_request = quiet["receipt"]["messageId"].as_str().unwrap().to_owned();
    let quiet_conversation = quiet["conversationId"].as_str().unwrap().to_owned();
    jobs(&mut mina);
    assert_eq!(mina.raise_approvals(&handle, None).await, 1);
    assert!(jobs(&mut mina).is_empty());
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    let card = listed["cards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["messageId"] == quiet_request.as_str())
        .unwrap_or_else(|| panic!("{listed}"))
        .clone();
    assert_eq!(card["state"], "nothing", "{card}");
    let opened = call(
        &mut mina,
        Operation::PrivateOpen,
        json!({"groupId": handle, "conversationId": quiet_conversation}),
    )
    .await
    .unwrap();
    assert_eq!(
        opened["page"]["messages"].as_array().unwrap().len(),
        1,
        "{opened}"
    );

    drop(_jo_watch);
    drop(mina);
    drop(jo_p);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
