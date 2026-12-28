//! Requests against a real single-server Group (local authority): the
//! records are sealed into the owner's stream exactly as the client does,
//! and every yes is confirmed by the server's local receipt.
use super::authority::Authority;
use super::owner_stream::OwnerIo;
use super::requests::{
    prompt_digest, Actor, As, Confirm, ConfirmNotice, Entry, ExactField, Plain, Prompt,
    RequestRecord, StateKind, Status, Steered, SteeredNotice, Stored, STREAM,
};
use super::{connect, private};
use crate::{Enrollment, Operation, Profile};
use common::{key, serve};
use serde_json::{json, Value};
use spaces_store::Service;

#[path = "../../tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod common;

const NOW_PLUS: u64 = 3_600_000;

fn now() -> u64 {
    spaces_client::now().unwrap()
}

async fn call(p: &mut Profile, op: Operation, input: Value) -> Result<Value, &'static str> {
    p.request(op, &input.to_string())
        .await
        .map_err(|e| e.code())
}

fn record(handle: &str, me: &str, id: &str, status: Status) -> RequestRecord {
    RequestRecord {
        group_id: handle.into(),
        channel_id: "0000000000000000000000000000cc01".into(),
        conversation_id: None,
        request_id: id.into(),
        version: 1,
        message_id: "0000000000000000000000000000dd01".into(),
        bot_id: "0000000000000000000000000000ee01".into(),
        asker: Actor {
            member_id: me.into(),
            stay: me.into(),
        },
        answer_readers: vec![me.into()],
        status,
    }
}

fn prompted(handle: &str, me: &str, id: &str) -> Stored {
    let step = "a".repeat(64);
    let mut r = record(
        handle,
        me,
        id,
        Status::Plain(Plain {
            state: StateKind::Waiting,
        }),
    );
    let mut prompt = Prompt {
        digest: String::new(),
        ability: "free_busy".into(),
        input: vec![
            ExactField {
                label: "Calendar".into(),
                value: "work".into(),
            },
            ExactField {
                label: "Start".into(),
                value: "2026-12-28T10:00:00.000Z".into(),
            },
            ExactField {
                label: "End".into(),
                value: "2026-12-28T11:00:00.000Z".into(),
            },
        ],
        receivers: vec![],
        to_bot_id: None,
        expires: now() + NOW_PLUS,
        as_: As::Asker,
    };
    prompt.digest = prompt_digest(handle, &r, &step, ConfirmNotice::ConfirmAction, me, &prompt);
    r.status = Status::Confirm(Confirm {
        notice: ConfirmNotice::ConfirmAction,
        approver: me.into(),
        prompt,
    });
    Stored {
        record: r,
        step: Some(step),
        slip: None,
        steps: Vec::new(),
    }
}

async fn list(p: &mut Profile, handle: &str) -> Value {
    let input = json!({"groupId": handle, "channelId": "0000000000000000000000000000cc01"});
    call(p, Operation::RequestsList, input).await.unwrap()
}

fn digest_of(s: &Stored) -> String {
    match &s.record.status {
        Status::Confirm(c) => c.prompt.digest.clone(),
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_work_on_one_server_with_local_receipts() {
    let data = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    common::protect(root.path(), 0o700);
    let mut store = Service::open(data.path()).unwrap();
    let g = store
        .create(&key(3), [1; 16], "Harbour Bakery", "Mina")
        .unwrap();
    drop(store);
    let (endpoint, stop, server) = serve(Service::open(data.path()).unwrap()).await;
    let mut p = Profile::open(
        root.path(),
        [9; 16],
        endpoint.clone(),
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(3)),
        }],
    )
    .unwrap();

    // The owner's first list sends the local genesis.
    let listed = call(&mut p, Operation::List, json!({})).await.unwrap();
    let handle = listed["groups"][0]["groupId"].as_str().unwrap().to_owned();
    let me = hex::encode(g.owner);
    // A live watch, as the desktop keeps: private is verified only while one
    // is open for the Group.
    let (_, _watch) = super::watch(
        &mut p,
        &json!({"groupId": handle, "channelIds": [hex::encode(g.general)]}).to_string(),
    )
    .await
    .unwrap();
    // This device's seal key, announced.
    call(
        &mut p,
        Operation::PrivateChannels,
        json!({"groupId": handle}),
    )
    .await
    .unwrap();

    // Seed the requests stream as the runtime does: sealed to this member.
    let steered = Stored {
        record: record(
            &handle,
            &me,
            "steered",
            Status::Steered(Steered {
                notice: SteeredNotice::SteeredWithoutRight,
                action_digest: "c".repeat(64),
                allowed: vec![me.clone()],
            }),
        ),
        step: None,
        slip: None,
        steps: Vec::new(),
    };
    let (yes, no) = (prompted(&handle, &me, "yes"), prompted(&handle, &me, "no"));
    let mut hidden = prompted(&handle, &me, "hidden");
    hidden.record.answer_readers = vec!["0000000000000000000000000000ab01".into()];
    {
        let seal = private::seal_key(&p.db, &handle).unwrap();
        let mut client = connect(&p.groups, &handle).await.unwrap();
        let authority = Authority::of_session(&mut client).await;
        assert!(matches!(authority, Authority::Local(_)), "{authority:?}");
        let general = client
            .group_directory()
            .await
            .unwrap()
            .channels
            .iter()
            .find(|c| c.is_general)
            .unwrap()
            .id;
        let mut io = OwnerIo::new(&mut client, handle.clone(), seal, general, authority);
        let (head, _) = io.read(STREAM).await.unwrap();
        let entry = Entry {
            write: None,
            records: vec![steered, yes.clone(), no.clone(), hidden],
        };
        let plain = serde_json::to_vec(&entry).unwrap();
        let outcome = io.write(STREAM, &head, &[5; 32], &plain, false).await;
        assert_eq!(outcome, super::requests::Appended::Recorded);
    }

    let rows = list(&mut p, &handle).await["requests"].clone();
    let ids: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["requestId"].as_str().unwrap())
        .collect();
    // A request whose answer this member no longer reads is never shown.
    assert_eq!(ids, ["steered", "yes", "no"]);

    // Yes: an effect, stored only with the server's local receipt.
    let confirm = |id: &str, digest: &str, yes: bool, op: &str| json!({"groupId": handle, "requestId": id, "opId": op, "digest": digest, "yes": yes});
    assert_eq!(
        call(
            &mut p,
            Operation::RequestsConfirm,
            confirm("yes", &digest_of(&yes), true, "op-yes")
        )
        .await,
        Ok(json!({}))
    );
    // The same opId and input again: the first result.
    assert_eq!(
        call(
            &mut p,
            Operation::RequestsConfirm,
            confirm("yes", &digest_of(&yes), true, "op-yes")
        )
        .await,
        Ok(json!({}))
    );
    // A digest that is not the current one: stale_revision.
    assert_eq!(
        call(
            &mut p,
            Operation::RequestsConfirm,
            confirm("no", &"f".repeat(64), true, "op-old")
        )
        .await,
        Err("stale_revision")
    );
    // No: not an effect, and the request ends.
    assert_eq!(
        call(
            &mut p,
            Operation::RequestsConfirm,
            confirm("no", &digest_of(&no), false, "op-no")
        )
        .await,
        Ok(json!({}))
    );
    // Do this myself: a new request in this member's own name.
    assert_eq!(
        call(
            &mut p,
            Operation::RequestsMine,
            json!({"groupId": handle, "requestId": "steered", "opId": "mine-1"})
        )
        .await,
        Ok(json!({}))
    );
    // The hidden one cannot be cancelled either.
    assert_eq!(
        call(
            &mut p,
            Operation::RequestsCancel,
            json!({"groupId": handle, "requestId": "hidden", "opId": "c-1"})
        )
        .await,
        Err("not_available")
    );

    let rows = list(&mut p, &handle).await["requests"].clone();
    let state = |id: &str| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["requestId"] == id)
            .map(|r| r["state"].clone())
    };
    assert_eq!(state("yes"), Some(json!("working")));
    assert_eq!(state("no"), Some(json!("cancelled")));
    assert_eq!(state("mine-1"), Some(json!("waiting")));
    assert_eq!(state("hidden"), None);

    // The Group offers requests: verified genesis, owner stream, private,
    // and approvals, its policy verifying.
    let features = call(&mut p, Operation::Features, json!({"groupId": handle}))
        .await
        .unwrap();
    let methods = features["methods"].as_array().unwrap();
    assert!(
        methods.contains(&json!("groups.requests.confirm")),
        "{features}"
    );
    // The Group's policy verifies (local authority), so approvals are
    // offered too (`owner_ops::request_features`).
    assert!(
        methods.contains(&json!("groups.approvals.list")),
        "{features}"
    );

    drop(p);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
