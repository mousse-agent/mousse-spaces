//! Messages through the bridge against a real server: one shape on a page,
//! by ID and live, what became of a change, and what a watch tells.
use super::Watch;
use crate::{Enrollment, Operation, Profile, FRAME};
use common::{key, Loopback, Running};
use serde_json::{json, Value};
use spaces_client::Endpoint;
use spaces_core::{wire, Command, Id};
use spaces_store::{Service, SoftwareKey};
use std::{net::SocketAddr, path::Path, time::Duration};

#[path = "../../tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod common;

const MINA: u8 = 3;
const JO: u8 = 4;

/// Mina's Group with Jo in it.
struct Room {
    data: tempfile::TempDir,
    group: Id,
    general: Id,
    mina: String,
    jo: String,
    loopback: Loopback,
}
impl Room {
    fn new() -> Self {
        let data = tempfile::tempdir().unwrap();
        let mut store = Service::open(data.path()).unwrap();
        let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
        let admit = Command::Admit {
            display: "Jo".into(),
            key: key(JO).public_key(),
            admin: false,
        };
        let mina = store.session(g.group, &key(MINA)).unwrap();
        let jo = mina.apply([2; 16], 1, admit).unwrap().id;
        Self {
            data,
            group: g.group,
            general: g.general,
            mina: hex::encode(g.owner),
            jo: hex::encode(jo),
            loopback: Loopback::new(),
        }
    }

    /// Serve what is in `data`, at the address of an earlier server.
    async fn serve(&self, data: &Path, at: Option<SocketAddr>) -> Running {
        let at = at.unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
        let store = Service::open(data).unwrap();
        self.loopback.serve(at, store, key(2).public_key()).await
    }

    /// A copy of what the server has, made while it is stopped.
    fn copy(&self) -> tempfile::TempDir {
        let copy = tempfile::tempdir().unwrap();
        copy_into(self.data.path(), copy.path());
        copy
    }

    async fn person(&self, endpoint: &Endpoint, n: u8) -> Person {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        common::protect(root.path(), 0o700);
        let enrollment = Enrollment {
            group: self.group,
            signer: Box::new(key(n)),
        };
        let profile = Profile::open(root.path(), [n; 16], endpoint.clone(), vec![enrollment]);
        let profile = profile.unwrap();
        Person {
            handle: profile.groups[0].handle.clone(),
            general: hex::encode(self.general),
            profile,
            sent: 0,
            _root: root,
        }
    }
}

async fn stopped((_, stop, server): Running) {
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

struct Person {
    profile: Profile,
    handle: String,
    general: String,
    sent: u32,
    _root: tempfile::TempDir,
}
impl Person {
    /// Ask about the Group's channel.
    async fn ask(&mut self, op: Operation, mut input: Value) -> Result<Value, &'static str> {
        input["groupId"] = json!(self.handle);
        input["channelId"] = json!(self.general);
        let answer = self.profile.request(op, &input.to_string()).await;
        answer.map_err(|e| e.code())
    }

    /// Send a message, with `more` in the request. The receipt.
    async fn says(&mut self, text: &str, more: Value) -> Value {
        self.sent += 1;
        let mut input = json!({"clientMessageId": format!("m-{}", self.sent),
            "text": text, "mentions": []});
        let more = more.as_object().unwrap().clone();
        input.as_object_mut().unwrap().extend(more);
        self.ask(Operation::Send, input).await.unwrap()
    }

    async fn message(&mut self, id: &Value) -> Value {
        let got = self.ask(Operation::MessagesGet, json!({"messageIds": [id]}));
        got.await.unwrap()["messages"][0].clone()
    }

    async fn watch(&mut self, place: Option<&Value>) -> (Value, Watch) {
        let mut input = json!({"groupId": self.handle, "channelIds": [self.general]});
        if let Some(place) = place {
            input["places"] = json!({ self.general.as_str(): place });
        }
        let (reply, watch) = self.profile.watch(&input.to_string()).await.unwrap();
        (reply["channels"][0].clone(), watch)
    }

    /// What the channel shows as unread: the main list, and replies.
    async fn unread(&mut self) -> (Value, Value) {
        let input = json!({"groupId": self.handle}).to_string();
        let info = self.profile.request(Operation::Info, &input).await.unwrap();
        let c = &info["channels"][0];
        (c["unread"].clone(), c["unreadReplies"].clone())
    }
}

/// The next notice about messages.
async fn told(watch: &mut Watch) -> Value {
    loop {
        let event = tokio::time::timeout(Duration::from_secs(10), watch.next()).await;
        let event = event.expect("a notice").unwrap();
        if event["reason"] == "messages" {
            return event;
        }
    }
}

fn op(n: u8) -> String {
    hex::encode([n; 16])
}

/// Everything a message can have, in the one shape, wherever it is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_is_the_same_on_a_page_by_its_id_and_live() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let mut jo = room.person(&running.0, JO).await;
    let (_, mut watch) = mina.watch(None).await;
    let now = spaces_client::now().unwrap();

    let question = mina.says("Which poster?", json!({})).await;
    let q = &question["messageId"];
    let place = json!({"parentId": q, "alsoInChannel": true, "people": [room.mina],
        "everyone": "here"});
    let reply = jo.says("The blue one.", place).await;
    assert_eq!((&reply["parentId"], &reply["sequence"]), (q, &json!("2")));
    let r = &reply["messageId"];
    let react = json!({"messageId": q, "emoji": "👀", "on": true});
    jo.ask(Operation::React, react).await.unwrap();
    let edit = json!({"messageId": q, "opId": op(1), "createdAt": now,
        "seen": "0", "text": "Which poster do we print?", "mentions": [], "people": [room.jo]});
    let edited = mina.ask(Operation::MessagesEdit, edit).await.unwrap();
    assert_eq!(edited["state"], "saved");
    let choose = json!({"messageId": q, "opId": op(2), "createdAt": now + 1,
        "seen": "0", "answer": {"messageId": r, "version": "0"}});
    let chosen = mina.ask(Operation::MessagesAnswer, choose).await.unwrap();

    let whole = &chosen["message"];
    let answer = json!({"messageId": r, "sequence": "2", "clock": "2", "parentId": q,
        "alsoInChannel": true, "memberId": room.jo, "created": whole["answer"]["message"]["created"],
        "committed": reply["committed"], "text": "The blue one.", "version": "0",
        "people": [room.mina], "everyone": "here"});
    let expected = json!({"messageId": q, "sequence": "1", "clock": "6", "memberId": room.mina,
        "created": question["created"], "committed": question["committed"],
        "text": "Which poster do we print?", "version": op(1), "edited": edited["message"]["edited"],
        "people": [room.jo],
        "reactions": [{"emoji": "👀", "memberIds": [room.jo]}],
        "replies": {"count": 1, "lastSequence": "2", "lastAt": reply["committed"],
            "writers": [{"memberId": room.jo}], "following": true, "unread": 0},
        "answer": {"version": op(2), "state": "chosen", "by": room.mina,
            "at": whole["answer"]["at"], "message": answer}});
    assert_eq!(*whole, expected);
    assert_eq!(mina.message(q).await, expected);

    let page = mina.ask(Operation::Open, json!({})).await.unwrap();
    assert_eq!(page["messages"][0], expected);
    assert_eq!(page["messages"][1]["messageId"], *r);
    // What the reply answers is on the page, so it isn't beside it too.
    assert!(page.get("parents").is_none());
    let under = mina
        .ask(Operation::Open, json!({"parentId": q}))
        .await
        .unwrap();
    assert_eq!((&under["parentId"], &under["parent"]), (q, &expected));
    assert_eq!(under["messages"][0]["messageId"], *r);
    let mut live = Value::Null;
    while live["clock"] != "6" {
        live = told(&mut watch).await["messages"][0].clone();
    }
    assert_eq!(live, expected);
    drop(watch);
    stopped(running).await;
}

/// The row `id` of a page.
fn answer_of(page: &Value, id: &Value) -> Value {
    let rows = page["messages"].as_array().unwrap();
    rows.iter().find(|m| m["messageId"] == *id).unwrap().clone()
}

/// What a page says beside its messages: what its replies answer, and what a
/// link to a reply opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_brings_what_its_replies_answer() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let first = mina.says("Who comes?", json!({})).await["messageId"].clone();
    let only = json!({"parentId": first});
    let one = mina.says("Me", only).await["messageId"].clone();
    for n in 0..50 {
        mina.says(&format!("m{n}"), json!({})).await;
    }
    let both = json!({"parentId": first, "alsoInChannel": true});
    let two = mina.says("Me too", both).await["messageId"].clone();

    let page = mina.ask(Operation::Open, json!({})).await.unwrap();
    assert_eq!(answer_of(&page, &two)["parentId"], first);
    assert_eq!(page["parents"], json!([mina.message(&first).await]));
    assert_eq!((&page["older"], page.get("newer")), (&json!(true), None));
    // With the message itself on the page it isn't there twice.
    let before = json!({"before": page["from"]});
    let page = mina.ask(Operation::History, before).await.unwrap();
    assert_eq!(page["messages"][0]["messageId"], first);
    assert_eq!((page.get("parents"), &page["newer"]), (None, &json!(true)));

    let link = json!({"around": one});
    let page = mina.ask(Operation::History, link).await.unwrap();
    assert_eq!(page["parentId"], first);
    let ids = page["messages"].as_array().unwrap().iter();
    let ids: Vec<_> = ids.map(|m| &m["messageId"]).collect();
    assert_eq!(ids, [&one, &two]);
    let nowhere = json!({"around": op(9)});
    assert_eq!(mina.ask(Operation::History, nowhere).await, Err("gone"));
    stopped(running).await;
}

/// The three outcomes of a change, and that the same request twice is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_says_what_became_of_it() {
    use Operation::{MessagesAnswer, MessagesEdit, MessagesRemove};
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let mut jo = room.person(&running.0, JO).await;
    let q = mina.says("Friday?", json!({})).await["messageId"].clone();
    let reply = json!({"parentId": q});
    let r = jo.says("Yes", reply).await["messageId"].clone();
    let edit = |id: &Value, n: u8, seen: &str, text: &str| {
        json!({"messageId": id, "opId": op(n), "createdAt": 1000 + u64::from(n),
            "seen": seen, "text": text, "mentions": []})
    };
    let choose = |n: u8, seen: &str, answer: Value| {
        json!({"messageId": q, "opId": op(n), "createdAt": 1000 + u64::from(n),
            "seen": seen, "answer": answer})
    };
    let remove = |id: &Value, n: u8| json!({"messageId": id, "opId": op(n), "createdAt": 1000});

    // The same request again is the first one, also over something newer.
    let first = edit(&q, 1, "0", "Saturday?");
    mina.ask(MessagesEdit, first.clone()).await.unwrap();
    let newer = mina.ask(MessagesEdit, edit(&q, 2, &op(1), "Sunday?"));
    assert_eq!(newer.await.unwrap()["message"]["text"], "Sunday?");
    let again = mina.ask(MessagesEdit, first.clone()).await.unwrap();
    assert_eq!(
        (&again["state"], &again["message"]["text"]),
        (&json!("saved"), &json!("Sunday?"))
    );
    let mut other = first;
    other["text"] = json!("Never?");
    assert_eq!(mina.ask(MessagesEdit, other).await, Err("id_conflict"));
    // From words that are no longer the newest: nothing written.
    let late = mina
        .ask(MessagesEdit, edit(&q, 3, "0", "Monday?"))
        .await
        .unwrap();
    assert_eq!(
        (&late["state"], &late["message"]["text"]),
        (&json!("changed"), &json!("Sunday?"))
    );

    // Chosen while the reply was edited: refused, with the new words.
    jo.ask(MessagesEdit, edit(&r, 4, "0", "No")).await.unwrap();
    let old = choose(5, "0", json!({"messageId": r, "version": "0"}));
    let refused = mina.ask(MessagesAnswer, old).await.unwrap();
    assert_eq!(
        (&refused["state"], refused["message"].get("answer")),
        (&json!("changed"), None)
    );
    let now = choose(6, "0", json!({"messageId": r, "version": op(4)}));
    let chosen = mina.ask(MessagesAnswer, now).await.unwrap();
    let state = |m: &Value| {
        (
            m["answer"]["state"].clone(),
            m["answer"]["message"]["text"].clone(),
        )
    };
    assert_eq!(state(&chosen["message"]), (json!("chosen"), json!("No")));
    jo.ask(MessagesEdit, edit(&r, 7, &op(4), "Maybe"))
        .await
        .unwrap();
    assert_eq!(
        state(&mina.message(&q).await),
        (json!("changed"), json!("Maybe"))
    );
    let back = choose(8, &op(6), Value::Null);
    let back = mina.ask(MessagesAnswer, back).await.unwrap();
    assert_eq!(state(&back["message"]), (json!("none"), Value::Null));
    let again = choose(9, &op(8), json!({"messageId": r, "version": op(7)}));
    mina.ask(MessagesAnswer, again).await.unwrap();

    // A removal says what it did, and nothing of the reply is left.
    assert_eq!(
        mina.ask(MessagesRemove, remove(&op(77).into(), 10))
            .await
            .unwrap(),
        json!({"state": "gone", "messageId": op(77), "reason": "expired"})
    );
    let removed = jo.ask(MessagesRemove, remove(&r, 11)).await.unwrap();
    assert_eq!(removed["state"], "saved");
    assert_eq!(
        removed["message"]["removed"],
        json!({"by": room.jo, "at": removed["message"]["removed"]["at"]})
    );
    assert_eq!(removed["message"]["text"], "");
    assert_eq!(
        state(&mina.message(&q).await),
        (json!("removed"), Value::Null)
    );
    let gone = json!({"state": "gone", "messageId": r, "reason": "removed"});
    let late = edit(&r, 12, &op(7), "But");
    assert_eq!(jo.ask(MessagesEdit, late).await.unwrap(), gone);
    let late = choose(13, &op(9), json!({"messageId": r, "version": op(7)}));
    assert_eq!(mina.ask(MessagesAnswer, late).await.unwrap(), gone);
    // Jo may not change what Mina wrote.
    assert_eq!(
        jo.ask(MessagesRemove, remove(&q, 14)).await,
        Err("access_denied")
    );
    stopped(running).await;
}

/// A send whose answer was lost goes again as the same message; one with
/// another place or other names is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_sent_again_is_one_reply() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let q = mina.says("Friday?", json!({})).await["messageId"].clone();
    let other = mina.says("Or not?", json!({})).await["messageId"].clone();
    let mut input = json!({"clientMessageId": op(1), "text": "Yes", "mentions": [],
        "parentId": q, "alsoInChannel": true, "people": [room.jo], "createdAt": spaces_client::now().unwrap()});
    let receipt = mina.ask(Operation::Send, input.clone()).await.unwrap();
    assert_eq!(
        mina.ask(Operation::Send, input.clone()).await.unwrap(),
        receipt
    );
    for (field, value) in [
        ("parentId", other.clone()),
        ("alsoInChannel", json!(false)),
        ("people", json!([])),
        ("everyone", json!("channel")),
    ] {
        let mut changed = input.clone();
        changed[field] = value;
        assert_eq!(
            mina.ask(Operation::Send, changed).await,
            Err("id_conflict"),
            "{field}"
        );
    }
    // A reply has no replies, and only a reply stands in both lists.
    input["clientMessageId"] = json!(op(2));
    input["parentId"] = receipt["messageId"].clone();
    assert_eq!(
        mina.ask(Operation::Send, input.clone()).await,
        Err("invalid_request")
    );
    input.as_object_mut().unwrap().remove("parentId");
    assert_eq!(
        mina.ask(Operation::Send, input).await,
        Err("invalid_request")
    );
    let page = mina
        .ask(Operation::Open, json!({"parentId": q}))
        .await
        .unwrap();
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);
    stopped(running).await;
}

/// Reading the channel past a reply leaves the reply unread, and the way to
/// it is on the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_stays_unread_when_the_channel_is_read_past_it() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let mut jo = room.person(&running.0, JO).await;
    let q = mina.says("Friday?", json!({})).await["messageId"].clone();
    // The first look of a new device leaves her place where it is.
    let first = mina.ask(Operation::Open, json!({})).await.unwrap();
    assert!(first.get("maxRead").is_none());
    jo.says("Yes", json!({"parentId": q})).await;
    jo.says("Lunch?", json!({})).await;
    assert_eq!(mina.unread().await, (json!(1), json!(1)));
    let read = mina.ask(Operation::MessagesRead, json!({"sequence": "3"}));
    let read = read.await.unwrap();
    assert_eq!(
        (&read["maxRead"], &read["unread"]),
        (&json!("3"), &json!(0))
    );
    assert_eq!(mina.unread().await, (json!(0), json!(1)));

    let page = mina.ask(Operation::Open, json!({})).await.unwrap();
    assert_eq!(page["repliesTo"], json!([q]));
    assert_eq!(page["messages"][0]["replies"]["unread"], 1);
    let (_, mut watch) = mina.watch(None).await;
    let under = mina
        .ask(Operation::Open, json!({"parentId": q}))
        .await
        .unwrap();
    assert_eq!(under["maxRead"], "2");
    let moved = tokio::time::timeout(Duration::from_secs(10), watch.next()).await;
    let moved = moved.unwrap().unwrap();
    assert_eq!((&moved["reason"], &moved["parentId"]), (&json!("read"), &q));
    assert_eq!(
        (&moved["maxRead"], &moved["unread"]),
        (&json!("2"), &json!(0))
    );
    assert_eq!(mina.unread().await, (json!(0), json!(0)));
    let page = mina.ask(Operation::Open, json!({})).await.unwrap();
    assert!(page.get("repliesTo").is_none());
    drop(watch);
    stopped(running).await;
}

/// More than one frame holds, told at once: every notice fits one, and an app
/// that stops after any of them goes on from its place without a gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_fit_a_frame_and_each_has_a_place_to_go_on_from() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let mut jo = room.person(&running.0, JO).await;
    let (start, watch) = mina.watch(None).await;
    drop(watch);
    // Quotes are two bytes each in JSON.
    for n in 0..20 {
        jo.says(&format!("{n:040}{}", "\"".repeat(15_000)), json!({}))
            .await;
    }
    let mut place = start["place"].clone();
    let (mut seen, mut stops) = (Vec::new(), 0);
    loop {
        let (reply, mut watch) = mina.watch(Some(&place)).await;
        assert!(reply.get("reset").is_none());
        let event = told(&mut watch).await;
        assert!(serde_json::to_vec(&event).unwrap().len() < FRAME);
        for m in event["messages"].as_array().unwrap() {
            assert!(m.get("partial").is_none());
            seen.push(m["sequence"].as_str().unwrap().parse::<u64>().unwrap());
        }
        place = event["place"].clone();
        stops += 1;
        if event["more"] != true {
            break;
        }
    }
    assert_eq!(seen, (1..=20).collect::<Vec<_>>());
    assert!(stops > 2);
    stopped(running).await;
}

/// Words that are too long to come live are named as missing, and are whole
/// on a page, by the message's ID and in what an edit answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_words_are_missing_only_live() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let mut jo = room.person(&running.0, JO).await;
    let (_, mut watch) = mina.watch(None).await;
    let long = "Söndag. ".repeat(6000);
    let q = jo.says(&long, json!({})).await["messageId"].clone();
    let live = told(&mut watch).await["messages"][0].clone();
    assert_eq!(live["partial"], json!(["text"]));
    let start = live["text"].as_str().unwrap();
    assert!(start.len() > 1000 && long.starts_with(start), "{start}");
    assert_eq!(mina.message(&q).await["text"], long);

    let longer = "Måndag. ".repeat(9000);
    let edit = json!({"messageId": q, "opId": op(1), "createdAt": 1000, "seen": "0",
        "text": longer, "mentions": []});
    let edited = jo.ask(Operation::MessagesEdit, edit).await.unwrap();
    assert_eq!(edited["message"]["text"], longer);
    let page = mina.ask(Operation::Open, json!({})).await.unwrap();
    assert_eq!(page["messages"][0], edited["message"]);
    drop(watch);
    stopped(running).await;
}

/// The bot that runs on Mina's device in [`a_restored_server_costs_nobody_a_message`].
struct Runner {
    bot: Value,
    place: Option<Value>,
}
impl Runner {
    /// Answer whoever asks after the place it kept. What they asked.
    async fn turn(&mut self, on: &mut Person) -> Vec<Value> {
        let mut ask = json!({"groupId": on.handle, "botId": self.bot});
        if let Some(place) = &self.place {
            ask["after"] = place.clone();
        }
        let ask = ask.to_string();
        let page = on.profile.request(Operation::BotsMentions, &ask).await;
        let page = page.unwrap();
        self.place.get_or_insert(page["place"].clone());
        let mut asked = Vec::new();
        for row in page["mentions"].as_array().unwrap() {
            let id = row["messageId"].as_str().unwrap();
            let reply = json!({"groupId": on.handle, "botId": self.bot, "opId": id,
                "channelId": row["channelId"], "replyTo": id, "version": row["version"],
                "text": "Yes."})
            .to_string();
            let sent = on.profile.request(Operation::BotsReply, &reply);
            assert!(sent.await.unwrap()["messageId"].is_string());
            self.place = Some(row["place"].clone());
            asked.push(row["text"].clone());
        }
        asked
    }
}

/// A server starts again from a copy of its file that is some messages old,
/// and the same devices and the same bot come back to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_server_costs_nobody_a_message() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let endpoint = running.0.clone();
    let at = endpoint.address.loopback();
    let mut mina = room.person(&endpoint, MINA).await;
    let mut jo = room.person(&endpoint, JO).await;
    let register = json!({"groupId": mina.handle, "opId": "bot", "expectedRevision": "2",
        "name": "Notes"})
    .to_string();
    let made = mina.profile.request(Operation::BotsRegister, &register);
    let bot = made.await.unwrap()["botId"].clone();
    let on = json!({"groupId": mina.handle, "botId": bot}).to_string();
    let read = mina.profile.request(Operation::RightsRead, &on).await;
    let everyone = json!({"groupId": mina.handle, "opId": "right", "botId": bot,
        "expectedVersion": read.unwrap()["version"], "abilities": [{"abilityId": "answer", "version": 1,
            "to": [{"kind": "everyone"}]}]})
    .to_string();
    let saved = mina.profile.request(Operation::RightsSave, &everyone);
    assert_eq!(saved.await.unwrap()["set"], true);
    let named = json!({"mentions": [bot]});
    let mut notes = Runner { bot, place: None };
    mina.says("Before it was set up", named.clone()).await;
    assert!(notes.turn(&mut mina).await.is_empty());
    mina.says("One?", named.clone()).await;
    assert_eq!(notes.turn(&mut mina).await, ["One?"]);
    let kept = mina.says("Kept", json!({})).await["messageId"].clone();
    let slip = mina.says("By mistake", json!({})).await["messageId"].clone();
    let other = jo.says("By mistake too", json!({})).await["messageId"].clone();
    let both = jo.says("Seen by Mina", json!({})).await["messageId"].clone();
    let (now, watch) = mina.watch(None).await;
    // Mina's app ends right after a removal, before it kept a later place.
    let early = now["place"].clone();
    drop(watch);
    stopped(running).await;
    let copy = room.copy();

    // What the copy doesn't have.
    let running = room.serve(room.data.path(), at).await;
    let remove = json!({"messageId": slip, "opId": op(1), "createdAt": 1000});
    mina.ask(Operation::MessagesRemove, remove).await.unwrap();
    for (id, n) in [(&other, 2), (&both, 3)] {
        let remove = json!({"messageId": id, "opId": op(n), "createdAt": 1000});
        jo.ask(Operation::MessagesRemove, remove).await.unwrap();
    }
    for text in ["Two?", "Three?"] {
        mina.says(text, named.clone()).await;
    }
    assert_eq!(notes.turn(&mut mina).await, ["Two?", "Three?"]);
    // Each reads further than the copy goes. Jo's app keeps no place, and
    // Mina's only the early one, which the copy knows.
    for who in [&mut mina, &mut jo] {
        who.ask(Operation::Open, json!({})).await.unwrap();
        assert_eq!(who.unread().await.0, 0);
    }
    stopped(running).await;

    let running = room.serve(copy.path(), at).await;
    assert_eq!(mina.message(&slip).await["text"], "By mistake");
    let (reply, watch) = mina.watch(Some(&early)).await;
    assert_eq!(reply["reset"], true);
    assert!(mina.message(&slip).await.get("removed").is_some());
    assert_eq!(mina.message(&kept).await["text"], "Kept");
    drop(watch);

    let remove = json!({"messageId": both, "opId": op(4), "createdAt": 1000});
    mina.ask(Operation::MessagesRemove, remove).await.unwrap();
    let (reply, watch) = jo.watch(None).await;
    assert_eq!(reply["reset"], true);
    assert!(jo.message(&other).await.get("removed").is_some());
    // It is settled: a later watch has nothing to look at.
    let again = "SELECT count(*) FROM removals WHERE again";
    let again = jo.profile.db.query_row(again, [], |r| r.get(0));
    assert_eq!(again, Ok(0));
    assert!(notes.turn(&mut mina).await.is_empty());
    let unread = jo.unread().await.0.as_u64().unwrap();
    mina.says("Four?", named.clone()).await;
    mina.says("Five", json!({})).await;
    assert_eq!(jo.unread().await.0, unread + 2);
    let unread = mina.unread().await.0.as_u64().unwrap();
    jo.says("Six", json!({})).await;
    assert_eq!(mina.unread().await.0, unread + 1);
    assert_eq!(notes.turn(&mut mina).await, ["Four?"]);
    mina.says("Seven?", named).await;
    assert_eq!(notes.turn(&mut mina).await, ["Seven?"]);
    assert!(notes.turn(&mut mina).await.is_empty());
    drop(watch);
    stopped(running).await;
}

/// A message was removed, and then one copy of the server's file after another
/// is put back: from before the message, and from before its removal. The app
/// has no place, so only what the device keeps can tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_message_stays_removed_whichever_copies_are_put_back() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let endpoint = running.0.clone();
    let at = endpoint.address.loopback();
    let mut mina = room.person(&endpoint, MINA).await;
    mina.says("Hello", json!({})).await;
    stopped(running).await;
    let without = room.copy();

    let running = room.serve(room.data.path(), at).await;
    let slip = mina.says("By mistake", json!({})).await["messageId"].clone();
    stopped(running).await;
    let with = room.copy();

    let running = room.serve(room.data.path(), at).await;
    let remove = json!({"messageId": slip, "opId": op(1), "createdAt": 1000});
    mina.ask(Operation::MessagesRemove, remove).await.unwrap();
    stopped(running).await;
    for copy in [&without, &with, &with, &without, &with] {
        let data = tempfile::tempdir().unwrap();
        copy_into(copy.path(), data.path());
        let running = room.serve(data.path(), at).await;
        let (reply, watch) = mina.watch(None).await;
        assert_eq!(reply["reset"], true);
        let now = mina.message(&slip).await;
        let there = copy.path() == with.path();
        assert_eq!(now.get("removed").is_some(), there, "{now}");
        drop(watch);
        stopped(running).await;
    }
}

/// After a copy was put back the server starts more often than a watch can
/// name places, and Mina's app reads in between without one. The removal from
/// before the copy is not among those it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_message_stays_removed_however_often_the_server_starts() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let endpoint = running.0.clone();
    let at = endpoint.address.loopback();
    let mut mina = room.person(&endpoint, MINA).await;
    let mut jo = room.person(&endpoint, JO).await;
    let slip = mina.says("By mistake", json!({})).await["messageId"].clone();
    stopped(running).await;
    let copy = room.copy();
    let running = room.serve(room.data.path(), at).await;
    let remove = json!({"messageId": slip, "opId": op(1), "createdAt": 1000});
    mina.ask(Operation::MessagesRemove, remove).await.unwrap();
    stopped(running).await;

    for _ in 0..=wire::messages::HAD {
        let running = room.serve(copy.path(), at).await;
        jo.says("Good morning", json!({})).await;
        mina.ask(Operation::Open, json!({})).await.unwrap();
        stopped(running).await;
    }
    let running = room.serve(copy.path(), at).await;
    let (reply, watch) = mina.watch(None).await;
    assert_eq!(reply["reset"], true);
    assert!(mina.message(&slip).await.get("removed").is_some());
    drop(watch);
    // All of them are settled with that.
    let (reply, watch) = mina.watch(None).await;
    assert_eq!(reply.get("reset"), None);
    drop(watch);
    stopped(running).await;
}

/// Three devices of Jo's: one opened the channel, one marked it as read, and
/// one searched it. That is all each has kept, and enough to notice that the
/// server was restored from a copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whatever_a_device_kept_of_a_channel_shows_that_the_server_was_restored() {
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let endpoint = running.0.clone();
    let at = endpoint.address.loopback();
    let mut mina = room.person(&endpoint, MINA).await;
    mina.says("One", json!({})).await;
    stopped(running).await;
    let copy = room.copy();

    let running = room.serve(room.data.path(), at).await;
    mina.says("Two", json!({})).await;
    let mut opened = room.person(&endpoint, JO).await;
    opened.ask(Operation::Open, json!({})).await.unwrap();
    let mut marked = room.person(&endpoint, JO).await;
    let read = marked.ask(Operation::MessagesRead, json!({"sequence": "2"}));
    read.await.unwrap();
    let mut searched = room.person(&endpoint, JO).await;
    let Profile { db, groups, .. } = &mut searched.profile;
    let mut client = super::connect(groups, &searched.handle).await.unwrap();
    let me = client.member();
    super::transfer_scan::sync(
        &mut client,
        db,
        &searched.handle,
        me,
        room.general,
        &["Two"],
    )
    .await
    .unwrap();
    drop(client);
    stopped(running).await;

    let running = room.serve(copy.path(), at).await;
    for (device, name) in [
        (&mut opened, "opened"),
        (&mut marked, "marked"),
        (&mut searched, "searched"),
    ] {
        let (reply, watch) = device.watch(None).await;
        assert_eq!(reply["reset"], true, "{name}");
        assert_eq!(device.unread().await.0, 1, "{name}");
        drop(watch);
    }
    let general = &room.general;
    let found = super::transfer_scan::find_map(
        &searched.profile.db,
        &searched.handle,
        general,
        "Two",
        &hex::decode(&room.mina).unwrap().try_into().unwrap(),
        Some,
    );
    assert!(found.unwrap().is_none(), "it is of a message that is gone");
    stopped(running).await;
}

fn copy_into(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir(&to).unwrap();
            #[cfg(unix)]
            common::protect(&to, 0o700);
            copy_into(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}

/// More people react to one message than a notice has room for, though the
/// server could still send them. It says that they are missing; by its ID and
/// in the answer to a reaction the message is whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_reactions_than_a_notice_holds_are_missing_only_live() {
    const PEOPLE: u32 = 10_000;
    let room = Room::new();
    let mina_key: SoftwareKey = key(MINA);
    let message = [10u8; 16];
    {
        let store = Service::open(room.data.path()).unwrap();
        let mina = store.session(room.group, &mina_key).unwrap();
        let now = spaces_client::now().unwrap();
        let raw = wire::Message {
            group: room.group,
            channel: room.general,
            member: hex::decode(&room.mina).unwrap().try_into().unwrap(),
            author: mina_key.public_key(),
            id: message,
            created: now,
            text: "Hej".into(),
        };
        mina.send(&raw.signed(&mina_key).unwrap(), now).unwrap();
        mina.react(room.general, message, "🎉", true, now).unwrap();
    }
    // The others are written directly.
    let file = room
        .data
        .path()
        .join("spaces")
        .join(hex::encode(room.group));
    let mut db = rusqlite::Connection::open(file.join("space.sqlite")).unwrap();
    let tx = db.transaction().unwrap();
    for n in 0..PEOPLE {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id[15] = 0xaa;
        let member = "INSERT INTO members(id,display,role,active) VALUES(?,'P','member',1)";
        tx.execute(member, [id]).unwrap();
        let reaction = "INSERT INTO reactions VALUES(?,?,'👍',1)";
        tx.execute(reaction, rusqlite::params![message, id])
            .unwrap();
    }
    tx.commit().unwrap();
    drop(db);

    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let (_, mut watch) = mina.watch(None).await;
    let id = json!(hex::encode(message));
    let react = json!({"messageId": id, "emoji": "👍", "on": true});
    let written = mina.ask(Operation::React, react).await.unwrap();
    let live = told(&mut watch).await["messages"][0].clone();
    assert_eq!(
        (&live["partial"], live.get("reactions")),
        (&json!(["reactions"]), None)
    );
    let whole = mina.message(&id).await;
    assert_eq!(written["message"], whole);
    let thumbs = whole["reactions"].as_array().unwrap().iter();
    let thumbs = thumbs.clone().find(|r| r["emoji"] == "👍").unwrap();
    let people: std::collections::HashSet<_> =
        thumbs["memberIds"].as_array().unwrap().iter().collect();
    assert_eq!(people.len(), PEOPLE as usize + 1);
    // What isn't one emoji is refused.
    for emoji in [json!("ok"), json!("👍👍"), json!(""), json!(5)] {
        let bad = json!({"messageId": id, "emoji": emoji, "on": true});
        assert_eq!(
            mina.ask(Operation::React, bad).await,
            Err("invalid_request")
        );
    }
    drop(watch);
    stopped(running).await;
}

/// What a file is checked against is what its sender signed, also when no
/// page with the message was ever read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_of_a_message_that_came_only_live_is_checked() {
    use sha2::{Digest, Sha256};
    let room = Room::new();
    let running = room.serve(room.data.path(), None).await;
    let mut mina = room.person(&running.0, MINA).await;
    let mut jo = room.person(&running.0, JO).await;
    let (_, mut watch) = mina.watch(None).await;
    let begin = json!({"name": "plan.txt", "type": "text/plain", "size": "4",
        "sha256": hex::encode(Sha256::digest(b"plan"))});
    let upload = jo.ask(Operation::FilesBegin, begin).await.unwrap()["uploadId"].clone();
    let part = json!({"uploadId": upload, "offset": "0", "data": super::files::encode(b"plan")})
        .to_string();
    jo.profile
        .request(Operation::FilesPart, &part)
        .await
        .unwrap();
    let m = jo.says("Here", json!({"files": [upload]})).await["messageId"].clone();
    let live = told(&mut watch).await["messages"][0].clone();
    assert_eq!(live["files"][0]["name"], "plan.txt");
    let id: Id = hex::decode(m.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signed = &mina.profile.file_checks.signed;
    let hash: [u8; 32] = Sha256::digest(b"plan").into();
    assert_eq!(signed.hash(&mina.handle, id, 0), Some(hash));
    let read = json!({"messageId": m, "index": 0, "offset": "0"});
    assert!(mina.ask(Operation::FilesRead, read).await.is_ok());
    drop(watch);
    stopped(running).await;
}

/// The server can't use the Group's file when it starts, as with a full disk,
/// or the file is damaged. To everybody it is a server that doesn't answer
/// right now: the Group stays in the list, and all goes on once it is mended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fault_of_the_server_costs_nobody_the_group_or_a_message() {
    let room = Room::new();
    let mut running = room.serve(room.data.path(), None).await;
    let endpoint = running.0.clone();
    let at = endpoint.address.loopback();
    let mut mina = room.person(&endpoint, MINA).await;
    let first = mina.says("Hello", json!({})).await["messageId"].clone();
    mina.profile.request(Operation::List, "{}").await.unwrap();
    let spaces = room.data.path().join("spaces");
    let folder = spaces.join(hex::encode(room.group));
    let away = room.data.path().join("away");
    for damaged in [false, true] {
        stopped(running).await;
        std::fs::rename(&folder, &away).unwrap();
        if damaged {
            std::fs::create_dir(&folder).unwrap();
            #[cfg(unix)]
            common::protect(&folder, 0o700);
            copy_into(&away, &folder);
            std::fs::write(folder.join("space.sqlite"), [0xab; 9000]).unwrap();
        }
        running = room.serve(room.data.path(), at).await;
        let list = mina.profile.request(Operation::List, "{}").await.unwrap();
        assert_eq!(
            list["groups"],
            json!([{"groupId": mina.handle, "name": "Atlas", "unreachable": "unavailable",
                "channels": []}])
        );
        let unsent = json!({"clientMessageId": format!("once-{damaged}"), "text": "Friday?",
            "mentions": []});
        for _ in 0..2 {
            let answer = mina.ask(Operation::Send, unsent.clone()).await;
            assert_eq!(answer, Err("unavailable"));
        }
        let place = json!({"groupId": mina.handle, "channelIds": [mina.general]}).to_string();
        let watched = mina.profile.watch(&place).await.map_err(|e| e.code());
        assert_eq!(watched.err(), Some("unavailable"));

        if damaged {
            std::fs::remove_dir_all(&folder).unwrap();
        }
        std::fs::rename(&away, &folder).unwrap();
        let list = mina.profile.request(Operation::List, "{}").await.unwrap();
        assert_eq!(list["groups"][0].get("unreachable"), None);
        assert_eq!(mina.message(&first).await["text"], "Hello");
        let sent = mina.ask(Operation::Send, unsent.clone()).await.unwrap();
        let again = mina.ask(Operation::Send, unsent).await.unwrap();
        assert_eq!(sent["messageId"], again["messageId"]);
    }
    let mut jo = room.person(&endpoint, JO).await;
    assert_eq!(jo.unread().await.0, 3);
    stopped(running).await;
}

/// Every row a database holds.
fn rows(db: &rusqlite::Connection) -> Vec<String> {
    let tables = "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name";
    let mut tables = db.prepare(tables).unwrap();
    let names = tables.query_map([], |r| r.get::<_, String>(0)).unwrap();
    let mut all = Vec::new();
    for name in names.map(Result::unwrap) {
        let mut rows = db.prepare(&format!("SELECT * FROM {name}")).unwrap();
        let columns = rows.column_count();
        let mut rows = rows.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values = (0..columns).map(|n| row.get_ref(n).unwrap());
            all.push(format!("{name} {:?}", values.collect::<Vec<_>>()));
        }
    }
    all
}

/// Half of what a person does can't stay behind on a server that doesn't take
/// the rest: a file without its message, an offer nobody can read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_from_before_the_update_is_only_looked_at_and_left() {
    let room = Room::new();
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let store = Service::open(room.data.path()).unwrap();
    let older = mousse_spaces::Server::before_changes;
    let running = room.loopback.serve_older(any, store, older).await;
    let mut mina = room.person(&running.0, MINA).await;
    let mut jo = room.person(&running.0, JO).await;
    let (group, channel) = (mina.handle.clone(), mina.general.clone());
    let look = json!({"groupId": group}).to_string();
    let list = mina.profile.request(Operation::List, "{}").await.unwrap();
    assert_eq!(list["groups"][0]["name"], "Atlas");
    let info = mina.profile.request(Operation::Info, &look).await.unwrap();
    assert_eq!(info["revision"], "2");

    let server = room.data.path().join("spaces");
    let server = server.join(hex::encode(room.group)).join("space.sqlite");
    let server = rusqlite::Connection::open(server).unwrap();
    let before = (rows(&mina.profile.db), rows(&server));
    let expected = json!({"groupId": group, "opId": "op", "expectedRevision": "2"});
    let with = |more: Value| {
        let mut input = expected.clone();
        let more = more.as_object().unwrap().clone();
        input.as_object_mut().unwrap().extend(more);
        input
    };
    let writes = [
        (
            Operation::FilesBegin,
            json!({"groupId": group, "channelId": channel, "name": "plan.txt",
                "type": "text/plain", "size": "4", "sha256": hex::encode([1; 32])}),
        ),
        (
            Operation::TransferOffer,
            with(json!({"successorMemberId": room.jo})),
        ),
        (
            Operation::Send,
            json!({"groupId": group, "channelId": channel, "clientMessageId": "m",
                "text": "Friday", "mentions": []}),
        ),
        (
            Operation::ChannelCreate,
            with(json!({"name": "Plans", "memberIds": [room.mina], "botIds": []})),
        ),
        (Operation::BotsRegister, with(json!({"name": "Notes"}))),
        (
            Operation::Permissions,
            with(json!({"membersCanAddChannels": true, "membersCanInvite": true})),
        ),
    ];
    for (op, input) in writes {
        let answer = mina.profile.request(op, &input.to_string()).await;
        let answer = answer.map_err(|e| e.code());
        assert_eq!(answer, Err("server_update_required"), "{input}");
    }
    let watch = json!({"groupId": group, "channelIds": [channel]}).to_string();
    let watched = mina.profile.watch(&watch).await.map_err(|e| e.code());
    assert_eq!(watched.err(), Some("server_update_required"));
    assert_eq!((rows(&mina.profile.db), rows(&server)), before);
    let works = mina.profile.request(Operation::Features, &look).await;
    assert_eq!(works.unwrap()["methods"], json!(["groups.features"]));

    let leave = json!({"groupId": jo.handle, "opId": "bye", "expectedRevision": "2"}).to_string();
    let left = jo.profile.request(Operation::Leave, &leave);
    assert_eq!(left.await.unwrap()["revision"], "3");
    let delete = json!({"groupId": group, "opId": "end", "expectedRevision": "3"}).to_string();
    let gone = mina.profile.request(Operation::Delete, &delete);
    gone.await.unwrap();
    stopped(running).await;
}
