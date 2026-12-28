//! Direct asks delivered with the asking reply, against a real
//! single-server Group: Jo asks Mina's bot while Mina's profile is not
//! running; Mina's startup scan verifies the carried slip, imports it once
//! and raises one card, also across a restart and a lost answer. A stale
//! role, a revoked device and a bot no longer run here raise nothing, and
//! the last two import nothing.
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

const BOT_SECRET: [u8; 32] = [23; 32];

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

fn start_input(h: &str, general: &str, bot: Id, op: &str, text: &str) -> Value {
    json!({"groupId": h, "channelId": general, "memberIds": [],
        "botIds": [hex::encode(bot)], "clientMessageId": op, "text": text,
        "mentions": [hex::encode(bot)], "audienceVersion": 1})
}

/// A member asks `bot` in a new private conversation: the message ID.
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
        start_input(&h, general, bot, op, text),
    )
    .await
    .unwrap();
    started["receipt"]["messageId"].as_str().unwrap().to_owned()
}

/// The asks this profile imported in `scope`: (request, message, slip).
fn imported(p: &Profile, scope: &str) -> Vec<(Id, Id, Vec<u8>)> {
    let exists: bool =
        p.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='group_asks_received')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    if !exists {
        return Vec::new();
    }
    let mut q = p
        .db
        .prepare(
            "SELECT request,message,slip FROM group_asks_received WHERE scope=? ORDER BY at,request",
        )
        .unwrap();
    q.query_map([scope], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

/// The slip the asker's device kept and sealed for `op`'s ask of `bot`.
fn kept_slip(p: &Profile, scope: &str, op: &str, bot: Id) -> Vec<u8> {
    p.db.query_row(
        "SELECT slip FROM private_asks WHERE scope=? AND op_id=? AND bot=?",
        rusqlite::params![scope, op, bot],
        |r| r.get(0),
    )
    .unwrap()
}

fn id(hex_id: &str) -> Id {
    hex::decode(hex_id).unwrap().try_into().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_ask_reaches_the_bots_runner_once_and_never_when_revoked_or_stale() {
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
    let both = AnswerRight {
        everyone: false,
        roles: vec![],
        people: vec![jo, sam],
    };
    mina_session
        .apply(
            [6; 16],
            rev(&mina_session),
            Command::SetAnswerRight {
                bot,
                right: both.clone(),
            },
        )
        .unwrap();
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

    // Offline: Jo asks Mina's bot while Mina's profile is not running.
    let mut jo_p = open(roots[1].path(), 8, 4);
    let jo_handle = first_handle(&mut jo_p).await;
    let first = ask(&mut jo_p, &general, bot, "q-1", "When is the launch?").await;

    // Mina starts: the bot's key, the watch, and the startup scan.
    let mut mina = open(roots[0].path(), 9, 3);
    let handle = first_handle(&mut mina).await;
    mina.db
        .execute(
            "INSERT INTO bot_keys(scope,op_id,name,secret,bot,removed) VALUES(?,?,?,?,?,0)",
            rusqlite::params![handle, "bot-1", "Notes", BOT_SECRET, bot],
        )
        .unwrap();
    let watch = json!({"groupId": handle, "channelIds": [general]}).to_string();
    let (_, mina_watch) = super::watch(&mut mina, &watch).await.unwrap();
    call(
        &mut mina,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();
    assert_eq!(mina.raise_approvals(&handle, None).await, 1);

    // The verified ask is imported once: Jo's request (its ID derived as
    // before, under Jo's own handle), the asking message, and exactly the
    // signed slip Jo's device kept and sealed.
    let rows = imported(&mina, &handle);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0].0,
        super::private::request_id(&jo_handle, "q-1", &bot)
    );
    assert_eq!(rows[0].1, id(&first));
    assert_eq!(rows[0].2, kept_slip(&jo_p, &jo_handle, "q-1", bot));

    // Exactly once: scanned again, and after a restart, nothing more.
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    drop(mina_watch);
    drop(mina);
    let mut mina = open(roots[0].path(), 9, 3);
    assert_eq!(first_handle(&mut mina).await, handle);
    let (_, mina_watch) = super::watch(&mut mina, &watch).await.unwrap();
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    assert_eq!(imported(&mina, &handle).len(), 1);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert_eq!(cards(&listed), vec![first.clone()], "{listed}");

    // A lost answer: the start was stored, but Jo's device never heard. The
    // retry sends the same bytes (the same slip) and gets the same message.
    let second = ask(&mut jo_p, &general, bot, "q-2", "And the menu?").await;
    let slip = kept_slip(&jo_p, &jo_handle, "q-2", bot);
    jo_p.db
        .execute(
            "UPDATE private_ops SET seq=NULL, done=0 WHERE scope=? AND op_id='q-2'",
            [&jo_handle],
        )
        .unwrap();
    let again = call(
        &mut jo_p,
        Operation::PrivateStart,
        start_input(&jo_handle, &general, bot, "q-2", "And the menu?"),
    )
    .await
    .unwrap();
    assert_eq!(again["receipt"]["messageId"], second.as_str(), "{again}");
    assert_eq!(kept_slip(&jo_p, &jo_handle, "q-2", bot), slip);
    assert_eq!(mina.raise_approvals(&handle, None).await, 1);
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let rows = imported(&mina, &handle);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().any(|r| r.1 == id(&second) && r.2 == slip));

    // A stale role: Sam asks, then loses the right to ask the bot. The
    // slip verifies, but `propose` finds no live right: no card, for good.
    let mut sam_p = open(roots[2].path(), 7, 5);
    let third = ask(&mut sam_p, &general, bot, "q-3", "Is it open late?").await;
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
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(!cards(&listed).contains(&third), "{listed}");

    // A revoked device: Jo asks, then Jo's device is revoked before Mina's
    // scan. The slip no longer verifies under any device Jo holds: void,
    // nothing imported.
    let fourth = ask(&mut jo_p, &general, bot, "q-4", "Can I bring a friend?").await;
    let jo_device = endpoint.open(&key(4), g.group).await.unwrap().device_id();
    admin
        .command(
            [8; 16],
            Action::Revoke {
                member: jo,
                device: jo_device,
            },
        )
        .await
        .unwrap();
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(!cards(&listed).contains(&fourth), "{listed}");
    assert!(!imported(&mina, &handle).iter().any(|r| r.1 == id(&fourth)));

    // A bot no longer run here: Sam may ask again, but Mina's profile has
    // removed the bot. Nothing is imported or raised.
    admin
        .command([9; 16], Action::SetAnswerRight { bot, right: both })
        .await
        .unwrap();
    drop(admin);
    let fifth = ask(&mut sam_p, &general, bot, "q-5", "Who bakes on Sunday?").await;
    mina.db
        .execute("UPDATE bot_keys SET removed=1 WHERE scope=?", [&handle])
        .unwrap();
    assert_eq!(mina.raise_approvals(&handle, None).await, 0);
    let listed = call(&mut mina, Operation::ApprovalsList, json!({}))
        .await
        .unwrap();
    assert!(!cards(&listed).contains(&fifth), "{listed}");
    assert!(!imported(&mina, &handle).iter().any(|r| r.1 == id(&fifth)));
    let mut raised = cards(&listed);
    raised.sort();
    let mut expected = vec![first, second];
    expected.sort();
    assert_eq!(raised, expected, "{listed}");

    drop(mina_watch);
    drop(mina);
    drop(jo_p);
    drop(sam_p);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
