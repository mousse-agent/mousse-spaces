//! The approval card trigger against a real single-server Group: a request
//! to the owner's personal bot raises one card, once, also across a
//! restart; a request whose asker left, or who may no longer ask the bot,
//! raises none.
//!
//! Written without a local build (owner directive); CI runs it.
use crate::{Enrollment, Operation, Profile};
use common::{key, serve};
use mousse_net_core::identity::SoftwareKey;
use serde_json::{json, Value};
use spaces_core::{rights::AnswerRight, wire::Action, Command, Id};
use spaces_store::Service;

#[path = "../../tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod common;

const BOT_SECRET: [u8; 32] = [21; 32];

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
    let bot_key = SoftwareKey::from_secret_bytes(&BOT_SECRET).unwrap();
    let bot = mina_session
        .apply(
            [4; 16],
            rev(&mina_session),
            Command::RegisterPersonalBot {
                name: "Notes".into(),
                key: bot_key.public_key(),
            },
        )
        .unwrap()
        .id;
    mina_session
        .apply([5; 16], rev(&mina_session), Command::ApproveBot(bot))
        .unwrap();
    mina_session
        .apply(
            [6; 16],
            rev(&mina_session),
            Command::SetAnswerRight {
                bot,
                right: AnswerRight {
                    everyone: false,
                    roles: vec![],
                    people: vec![jo, sam],
                },
            },
        )
        .unwrap();
    drop(mina_session);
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
    mina.db
        .execute(
            "INSERT INTO bot_keys(scope,op_id,name,secret,bot,removed) VALUES(?,?,?,?,?,0)",
            rusqlite::params![handle, "bot-1", "Notes", BOT_SECRET, bot],
        )
        .unwrap();
    let (_, _mina_watch) = super::watch(&mut mina, &watch(&handle)).await.unwrap();
    call(
        &mut mina,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();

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
    let admin_key = key(3);
    let mut admin = endpoint.open(&admin_key, g.group).await.unwrap();
    admin
        .command(
            [7; 16],
            Action::SetAnswerRight {
                bot,
                right: AnswerRight {
                    everyone: false,
                    roles: vec![],
                    people: vec![jo],
                },
            },
        )
        .await
        .unwrap();
    drop(admin);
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
