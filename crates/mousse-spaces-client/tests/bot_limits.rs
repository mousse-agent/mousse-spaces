//! `groups.bots.limits.read` and `groups.bots.limits.set` on a self-hosted
//! server: offered in `groups.features` only where the server keeps bot
//! limits, `unsupported` elsewhere; a set is journaled under its opId, so
//! the same input answers as the first time and other input conflicts.
mod common;

use common::key;
use mousse_spaces_client::{Enrollment, Id, Operation, Profile};
use serde_json::{json, Value};
use spaces_core::{rights::BotLimit, wire::Action, Command};
use spaces_store::Service;

const MINA: u8 = 3;
const JO: u8 = 4;
const BUILD: u8 = 20;
const NOTES: u8 = 21;

fn folder() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    root
}

async fn call(p: &mut Profile, op: &str, input: Value) -> Result<Value, String> {
    let op: Operation = serde_json::from_value(json!(op)).unwrap();
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code().to_owned())
}

/// Atlas: Mina (owner) and Jo, with Jo's bots Build and Notes, in a store
/// at `data`.
struct Seeded {
    group: Id,
    build: String,
    notes: String,
}

fn seed(data: &std::path::Path) -> Seeded {
    let mut store = Service::open(data).unwrap();
    let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(MINA)).unwrap();
    owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: key(JO).public_key(),
                admin: false,
            },
        )
        .unwrap();
    let jo = store.session(g.group, &key(JO)).unwrap();
    let bot = |op: u8, rev, n: u8, name: &str| {
        let id = jo
            .apply(
                [op; 16],
                rev,
                Command::RegisterBot {
                    name: name.into(),
                    key: key(n).public_key(),
                },
            )
            .unwrap()
            .id;
        hex::encode(id)
    };
    let build = bot(3, 2, BUILD, "Build");
    let notes = bot(4, 3, NOTES, "Notes");
    Seeded {
        group: g.group,
        build,
        notes,
    }
}

async fn open(
    root: &std::path::Path,
    profile: Id,
    endpoint: &spaces_client::Endpoint,
    group: Id,
    n: u8,
) -> (Profile, Value) {
    let enrolled = vec![Enrollment {
        group,
        signer: Box::new(key(n)),
    }];
    let mut p = Profile::open(root, profile, endpoint.clone(), enrolled).unwrap();
    let handle =
        call(&mut p, "groups.list", json!({})).await.unwrap()["groups"][0]["groupId"].clone();
    (p, handle)
}

async fn read(p: &mut Profile, handle: &Value) -> Value {
    call(p, "groups.bots.limits.read", json!({"groupId":handle}))
        .await
        .unwrap()
}

#[tokio::test]
async fn the_owner_reads_and_sets_its_bots_limits_once_per_op_id() {
    let data = folder();
    let s = seed(data.path());
    let running = common::serve(Service::open(data.path()).unwrap()).await;
    let jo_root = folder();
    let (mut jo, handle) = open(jo_root.path(), [8; 16], &running.0, s.group, JO).await;

    let features = call(&mut jo, "groups.features", json!({"groupId":handle}))
        .await
        .unwrap();
    let methods = features["methods"].as_array().unwrap();
    for name in ["groups.bots.limits.read", "groups.bots.limits.set"] {
        assert!(methods.contains(&json!(name)), "{features}");
    }
    assert_eq!(
        read(&mut jo, &handle).await,
        json!({"groupId":handle,"version":"0","bots":[]})
    );
    let set = |op: &str, expected: &str, bots: Value| json!({"groupId":handle,"opId":op,"expectedVersion":expected,"bots":bots});
    // Repeats are folded and the bot itself dropped.
    let first = set(
        "a",
        "0",
        json!([{"botId":s.build,"mayAsk":[s.notes,s.notes,s.build]}]),
    );
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", first.clone()).await,
        Ok(json!({"groupId":handle,"version":"1"}))
    );
    // Another set names only Notes and leaves Build's limit.
    let second = set("b", "1", json!([{"botId":s.notes,"mayAsk":[]}]));
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", second)
            .await
            .unwrap()["version"],
        "2"
    );
    let mut bots = vec![
        json!({"botId":s.build,"mayAsk":[s.notes]}),
        json!({"botId":s.notes,"mayAsk":[]}),
    ];
    bots.sort_by_key(|b| b["botId"].as_str().unwrap().to_owned());
    assert_eq!(
        read(&mut jo, &handle).await,
        json!({"groupId":handle,"version":"2","bots":bots})
    );
    // The first set again, as after a lost answer: its own version.
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", first)
            .await
            .unwrap()["version"],
        "1"
    );
    let status = call(
        &mut jo,
        "groups.commands.status",
        json!({"groupId":handle,"opId":"a"}),
    )
    .await
    .unwrap();
    assert_eq!(status["state"], "committed");
    assert_eq!(status["result"]["version"], "1");
    // The same opId with other input conflicts.
    let other = set("a", "2", json!([{"botId":s.build,"mayAsk":[]}]));
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", other).await,
        Err("id_conflict".into())
    );
    // A stale version is refused and frees its opId.
    let stale = set("c", "0", json!([{"botId":s.build,"mayAsk":[]}]));
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", stale).await,
        Err("stale_revision".into())
    );
    let fresh = set("c", "2", json!([{"botId":s.build,"mayAsk":[]}]));
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", fresh)
            .await
            .unwrap()["version"],
        "3"
    );
    // An ID that was never a bot here is invalid; more than 64 limits is
    // `limit` before anything is sent.
    let unknown = set(
        "d",
        "3",
        json!([{"botId":s.build,"mayAsk":[hex::encode([0x99u8; 16])]}]),
    );
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", unknown).await,
        Err("invalid_request".into())
    );
    let many: Vec<Value> = (0..65u8)
        .map(|n| json!({"botId":hex::encode([n; 16]),"mayAsk":[]}))
        .collect();
    assert_eq!(
        call(
            &mut jo,
            "groups.bots.limits.set",
            set("e", "3", json!(many))
        )
        .await,
        Err("limit".into())
    );
    let twice = json!([{"botId":s.build,"mayAsk":[]},{"botId":s.build,"mayAsk":[]}]);
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", set("f", "3", twice)).await,
        Err("invalid_request".into())
    );

    // Mina, the Group's owner, reads none of Jo's limits and sets none.
    let mina_root = folder();
    let (mut mina, mina_handle) = open(mina_root.path(), [7; 16], &running.0, s.group, MINA).await;
    assert_eq!(
        call(
            &mut mina,
            "groups.bots.limits.read",
            json!({"groupId":mina_handle})
        )
        .await,
        Ok(json!({"groupId":mina_handle,"version":"0","bots":[]}))
    );
    let theirs = json!({"groupId":mina_handle,"opId":"m","expectedVersion":"0",
        "bots":[{"botId":s.build,"mayAsk":[s.notes]}]});
    assert_eq!(
        call(&mut mina, "groups.bots.limits.set", theirs).await,
        Err("access_denied".into())
    );
    assert_eq!(read(&mut jo, &handle).await["version"], "3");
}

#[tokio::test]
async fn a_server_without_bot_limits_offers_neither_method() {
    let data = folder();
    let s = seed(data.path());
    let running = common::serve_without_bot_limits(Service::open(data.path()).unwrap()).await;
    let root = folder();
    let (mut jo, handle) = open(root.path(), [8; 16], &running.0, s.group, JO).await;
    let features = call(&mut jo, "groups.features", json!({"groupId":handle}))
        .await
        .unwrap();
    let methods = features["methods"].as_array().unwrap();
    assert!(!methods.contains(&json!("groups.bots.limits.read")));
    assert!(!methods.contains(&json!("groups.bots.limits.set")));
    assert_eq!(
        call(
            &mut jo,
            "groups.bots.limits.read",
            json!({"groupId":handle})
        )
        .await,
        Err("unsupported".into())
    );
    let set = json!({"groupId":handle,"opId":"a","expectedVersion":"0",
        "bots":[{"botId":s.build,"mayAsk":[]}]});
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", set).await,
        Err("unsupported".into())
    );
    // Nothing was journaled: on a server that keeps limits the same opId
    // would still be free.
    assert_eq!(
        call(
            &mut jo,
            "groups.commands.status",
            json!({"groupId":handle,"opId":"a"})
        )
        .await,
        Err("unknown_operation".into())
    );
}

/// A set signed for a server that keeps limits, replayed to one from
/// before them, is refused as such a server refuses a command it cannot
/// read, and nothing is kept.
#[tokio::test]
async fn a_server_without_bot_limits_refuses_a_set_it_is_sent() {
    let data = folder();
    let s = seed(data.path());
    let build: Id = hex::decode(&s.build).unwrap().try_into().unwrap();
    let (endpoint, stop, task) = common::serve(Service::open(data.path()).unwrap()).await;
    let newer = endpoint.open(&key(JO), s.group).await.unwrap();
    let action = Action::SetBotLimits {
        expected: 0,
        limits: vec![BotLimit {
            bot: build,
            may_ask: vec![],
        }],
    };
    let record = newer.prepare_command([5; 16], action).unwrap().record();
    drop(newer);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();

    let (endpoint, stop, task) =
        common::serve_without_bot_limits(Service::open(data.path()).unwrap()).await;
    let mut older = endpoint.open(&key(JO), s.group).await.unwrap();
    let saved = older.restore_command(&record).unwrap();
    assert_eq!(
        older.set_bot_limits(&saved).await,
        Err(spaces_client::Error::Denied)
    );
    drop(older);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let store = Service::open(data.path()).unwrap();
    let (version, limits) = store
        .session(s.group, &key(JO))
        .unwrap()
        .bot_limits()
        .unwrap();
    assert_eq!((version, limits.len()), (0, 0));
}

/// `count` more bots of Jo's, registered in the store at `data`: their IDs.
fn more_bots(data: &std::path::Path, group: Id, count: u8) -> Vec<String> {
    let store = Service::open(data).unwrap();
    let jo = store.session(group, &key(JO)).unwrap();
    (0..count)
        .map(|n| {
            let mut op = [0x60; 16];
            op[1] = n;
            let bot = Command::RegisterBot {
                name: format!("Bot {n}"),
                key: key(100 + n).public_key(),
            };
            let revision = jo.view().unwrap().revision;
            hex::encode(jo.apply(op, revision, bot).unwrap().id)
        })
        .collect()
}

/// One bot's list has no count of its own: 66 bots come back whole and
/// sorted, and a later set naming another bot leaves it as it was.
#[tokio::test]
async fn one_bots_list_of_66_comes_back_whole_and_a_later_set_leaves_it() {
    let data = folder();
    let s = seed(data.path());
    let mut more = more_bots(data.path(), s.group, 66);
    let running = common::serve(Service::open(data.path()).unwrap()).await;
    let root = folder();
    let (mut jo, handle) = open(root.path(), [8; 16], &running.0, s.group, JO).await;
    let wide = json!({"groupId":handle,"opId":"wide","expectedVersion":"0",
        "bots":[{"botId":s.build,"mayAsk":more}]});
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", wide)
            .await
            .unwrap()["version"],
        "1"
    );
    more.sort();
    let build = json!({"botId":s.build,"mayAsk":more});
    assert_eq!(
        read(&mut jo, &handle).await,
        json!({"groupId":handle,"version":"1","bots":[build]})
    );
    let notes = json!({"groupId":handle,"opId":"notes","expectedVersion":"1",
        "bots":[{"botId":s.notes,"mayAsk":[s.build]}]});
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", notes)
            .await
            .unwrap()["version"],
        "2"
    );
    let mut bots = vec![build, json!({"botId":s.notes,"mayAsk":[s.build]})];
    bots.sort_by_key(|b| b["botId"].as_str().unwrap().to_owned());
    assert_eq!(
        read(&mut jo, &handle).await,
        json!({"groupId":handle,"version":"2","bots":bots})
    );
}

/// A set whose signed command would not fit one control frame (16 KiB)
/// could never commit: it is `limit` before anything is journaled, so the
/// same opId sets a smaller list afterwards.
#[tokio::test]
async fn an_oversize_set_is_limit_and_keeps_nothing() {
    let data = folder();
    let s = seed(data.path());
    let running = common::serve(Service::open(data.path()).unwrap()).await;
    let root = folder();
    let (mut jo, handle) = open(root.path(), [8; 16], &running.0, s.group, JO).await;
    let many: Vec<String> = (0..1000u16)
        .map(|n| {
            let mut id = [0x77; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            hex::encode(id)
        })
        .collect();
    let big = json!({"groupId":handle,"opId":"big","expectedVersion":"0",
        "bots":[{"botId":s.build,"mayAsk":many}]});
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", big).await,
        Err("limit".into())
    );
    let status = json!({"groupId":handle,"opId":"big"});
    assert_eq!(
        call(&mut jo, "groups.commands.status", status).await,
        Err("unknown_operation".into())
    );
    let small = json!({"groupId":handle,"opId":"big","expectedVersion":"0",
        "bots":[{"botId":s.build,"mayAsk":[s.notes]}]});
    assert_eq!(
        call(&mut jo, "groups.bots.limits.set", small)
            .await
            .unwrap()["version"],
        "1"
    );
}
