//! Cross-member bot keys in a local-authority Group: each member's client
//! binds the key of the bot it registers, and another member's client
//! checks a request chain that bot signed with that key (`verify_chain`),
//! in both directions, across a server restart. A bot nobody bound, or one
//! removed since, has no key, so its pass does not verify.
mod common;

use common::{key, Loopback};
use mousse_spaces_client::{Enrollment, Id, Operation, Profile};
use serde_json::{json, Value};
use spaces_core::wire::requests::{
    link, resource, verify_chain, Keys, Move, Return, Slip, Step, Values,
};
use spaces_core::{Command, PublicKey};
use spaces_store::{Service, SoftwareKey};

const MINA: u8 = 3;
const JO: u8 = 4;
const KIM: u8 = 5;
const LEGACY: u8 = 20;
const REQUEST: Id = [9; 16];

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

async fn group(p: &mut Profile) -> Value {
    call(p, "groups.list", json!({})).await.unwrap()["groups"][0].clone()
}

fn id(v: &Value) -> Id {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// Keys as a reader's client gets them: the members' vouched devices and
/// the bots whose bindings verify.
struct Book {
    devices: Vec<(Id, PublicKey)>,
    bots: Vec<(Id, PublicKey)>,
}

impl Keys for Book {
    fn person(&self, member: Id) -> Vec<PublicKey> {
        self.devices
            .iter()
            .filter(|(m, _)| *m == member)
            .map(|(_, k)| *k)
            .collect()
    }
    fn bot(&self, bot: Id) -> Option<PublicKey> {
        self.bots.iter().find(|(b, _)| *b == bot).map(|(_, k)| *k)
    }
}

async fn book(endpoint: &spaces_client::Endpoint, n: u8, group: Id) -> Book {
    let device = key(n);
    let mut c = endpoint.open(&device, group).await.unwrap();
    let d = c.group_directory().await.unwrap();
    let general = d.channels.iter().find(|c| c.is_general).unwrap().id;
    let mut members: Vec<Id> = d.members.iter().map(|m| m.id).collect();
    members.sort_unstable();
    members.dedup();
    let devices = c.member_device_keys(&members, general).await.unwrap();
    let live: Vec<(Id, Id)> = d
        .bots
        .iter()
        .filter(|b| !b.inactive)
        .map(|b| (b.id, b.owner_member_id))
        .collect();
    let mut asked: Vec<Id> = live.iter().map(|(b, _)| *b).collect();
    asked.sort_unstable();
    asked.dedup();
    let bots = c.bot_keys(&asked, general, &live, &devices).await.unwrap();
    Book { devices, bots }
}

/// The key a profile keeps for the bot it registered.
fn bot_key(root: &std::path::Path, bot: Id) -> SoftwareKey {
    let db = rusqlite::Connection::open(root.join("client.sqlite")).unwrap();
    let secret: [u8; 32] = db
        .query_row(
            "SELECT secret FROM bot_keys WHERE bot=? AND secret IS NOT NULL",
            [bot],
            |r| r.get(0),
        )
        .unwrap();
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}

async fn register(p: &mut Profile, handle: &Value, op: &str, name: &str) -> Id {
    let info = call(p, "groups.info", json!({"groupId":handle}))
        .await
        .unwrap();
    let r = call(
        p,
        "groups.bots.register",
        json!({"groupId":handle,"opId":op,"expectedRevision":info["revision"],"name":name}),
    )
    .await
    .unwrap();
    id(&r["botId"])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_between_two_members_bots_verifies_both_ways_and_after_a_restart() {
    let data = folder();
    let mut store = Service::open(data.path()).unwrap();
    let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
    let owner = store.session(g.group, &key(MINA)).unwrap();
    for (n, k) in [JO, KIM].into_iter().enumerate() {
        owner
            .apply(
                [n as u8 + 2; 16],
                n as u64 + 1,
                Command::Admit {
                    display: format!("Member {k}"),
                    key: key(k).public_key(),
                    admin: false,
                },
            )
            .unwrap();
    }
    // A bot registered with no binding by any client (an older one's).
    let legacy = owner
        .apply(
            [4; 16],
            3,
            Command::RegisterBot {
                name: "Legacy".into(),
                key: key(LEGACY).public_key(),
            },
        )
        .unwrap()
        .id;
    drop(store);
    let cert = Loopback::new();
    let (endpoint, stop, task) = cert
        .serve(
            "127.0.0.1:0".parse().unwrap(),
            Service::open(data.path()).unwrap(),
            key(2).public_key(),
        )
        .await;
    let addr = endpoint.address.loopback().unwrap();
    let enrolled = |n: u8| {
        vec![Enrollment {
            group: g.group,
            signer: Box::new(key(n)),
        }]
    };
    let general = hex::encode(g.general);

    // Mina's first list sends the Group's local genesis.
    let mina_root = folder();
    let mut mina =
        Profile::open(mina_root.path(), [7; 16], endpoint.clone(), enrolled(MINA)).unwrap();
    group(&mut mina).await;

    // Jo and Kim run once (enrolling their devices), then each registers a
    // bot, which their client binds.
    let mut people = Vec::new();
    for (n, profile) in [(JO, [8; 16]), (KIM, [9; 16])] {
        let root = folder();
        let mut p = Profile::open(root.path(), profile, endpoint.clone(), enrolled(n)).unwrap();
        let row = group(&mut p).await;
        let handle = row["groupId"].clone();
        let (watching, watch) = p
            .watch(&json!({"groupId":handle,"channelIds":[general]}).to_string())
            .await
            .unwrap();
        assert_eq!(watching["private"], true, "{watching}");
        let bot = register(&mut p, &handle, "bot-1", &format!("Bot {n}")).await;
        people.push((root, p, handle, id(&row["myMemberId"]), bot, watch));
    }
    let (jo_bot, kim_bot) = (people[0].4, people[1].4);
    let jo_member = people[0].3;
    let jo_bot_key = bot_key(people[0].0.path(), jo_bot);

    // Jo asks Jo's bot; it passes to Kim's bot.
    let slip = Slip {
        group: g.group,
        request: REQUEST,
        asker: jo_member,
        bot: jo_bot,
        place: g.general,
        question: [6; 16],
        at: 1,
    }
    .signed_with(&key(JO))
    .unwrap();
    let res = resource("calendar");
    let pass = Step {
        group: g.group,
        request: REQUEST,
        previous: link(&slip),
        action: Move::Pass {
            from: jo_bot,
            to: kim_bot,
            ability: "free_busy".into(),
            resource: res,
            input: Values::default().digest(g.group, REQUEST, "free_busy", &res),
        },
    }
    .signed_with(&jo_bot_key)
    .unwrap();
    let steps = vec![pass];

    // Kim's client checks Jo's bot's pass with the key Jo's client bound.
    let at_kim = book(&endpoint, KIM, g.group).await;
    assert_eq!(at_kim.bot(jo_bot), Some(jo_bot_key.public_key()));
    assert_eq!(at_kim.bot(legacy), None, "nobody bound it");
    let chain = verify_chain(&slip, &steps, &at_kim).unwrap();
    assert_eq!(chain.current_bot(), kim_bot);

    // Kim's bot returns to Jo's; Jo's client checks the chain it answers,
    // with Kim's bot's key from Kim's binding.
    let back = Return::decode(
        &Return {
            request: REQUEST,
            step: chain.head(),
            result: Values::default(),
        }
        .encode(),
    )
    .unwrap();
    let at_jo = book(&endpoint, JO, g.group).await;
    assert_eq!(
        at_jo.bot(kim_bot),
        Some(bot_key(people[1].0.path(), kim_bot).public_key())
    );
    let mine = verify_chain(&slip, &steps, &at_jo).unwrap();
    assert_eq!(back.step, mine.head());
    assert_eq!(mine.current_bot(), kim_bot);

    // A server restart keeps the bindings.
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let (endpoint, stop, task) = cert
        .serve(
            addr,
            Service::open(data.path()).unwrap(),
            key(2).public_key(),
        )
        .await;
    let at_kim = book(&endpoint, KIM, g.group).await;
    assert!(verify_chain(&slip, &steps, &at_kim).is_ok());

    // Once Jo removes Jo's bot, its pass no longer verifies anywhere.
    let (_, jo, jo_handle, ..) = &mut people[0];
    let info = call(jo, "groups.info", json!({"groupId":jo_handle}))
        .await
        .unwrap();
    call(
        jo,
        "groups.bots.remove",
        json!({"groupId":jo_handle,"opId":"remove-1","expectedRevision":info["revision"],
            "botId":hex::encode(jo_bot)}),
    )
    .await
    .unwrap();
    let at_kim = book(&endpoint, KIM, g.group).await;
    assert_eq!(at_kim.bot(jo_bot), None);
    assert!(verify_chain(&slip, &steps, &at_kim).is_err());

    drop((people, mina));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
