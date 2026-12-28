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

/// The key a profile keeps for the bot it registered. Read only while that
/// profile is closed: an open one holds its database exclusively.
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

async fn register(person: &mut Person, op: &str, name: &str) -> Id {
    let handle = person.handle.clone();
    let p = person.p();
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

/// One member's client: its folder, profile, Group handle and member ID.
struct Person {
    root: tempfile::TempDir,
    /// `None` only while closed for a read of its database.
    p: Option<Profile>,
    handle: Value,
    member: Id,
    profile: Id,
    n: u8,
    group: Id,
    _watch: Option<mousse_spaces_client::Watch>,
}

fn enrolled(group: Id, n: u8) -> Vec<Enrollment> {
    vec![Enrollment {
        group,
        signer: Box::new(key(n)),
    }]
}

impl Person {
    fn p(&mut self) -> &mut Profile {
        self.p.as_mut().unwrap()
    }
    /// Close this member's client (it holds its database exclusively), run
    /// `f` on its folder, and open it again, as after a restart.
    fn offline<T>(
        &mut self,
        endpoint: &spaces_client::Endpoint,
        f: impl FnOnce(&std::path::Path) -> T,
    ) -> T {
        self._watch = None;
        self.p = None;
        let out = f(self.root.path());
        self.p = Some(
            Profile::open(
                self.root.path(),
                self.profile,
                endpoint.clone(),
                enrolled(self.group, self.n),
            )
            .unwrap(),
        );
        out
    }
    fn bot_key(&mut self, endpoint: &spaces_client::Endpoint, bot: Id) -> SoftwareKey {
        self.offline(endpoint, |root| bot_key(root, bot))
    }
}

/// A local-authority Group on a loopback server: Mina (owner, who sent the
/// genesis), and Jo and Kim, whose devices enrolled. Mina also has a bot
/// registered straight in the store, which no client ever bound.
struct World {
    data: tempfile::TempDir,
    group: Id,
    general: Id,
    cert: Loopback,
    running: Option<common::Running>,
    addr: std::net::SocketAddr,
    _mina: (tempfile::TempDir, Profile),
    jo: Person,
    kim: Person,
    legacy: Id,
}

async fn world() -> World {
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
    let running = cert
        .serve(
            "127.0.0.1:0".parse().unwrap(),
            Service::open(data.path()).unwrap(),
            key(2).public_key(),
        )
        .await;
    let endpoint = running.0.clone();
    let addr = endpoint.address.loopback().unwrap();
    let enrolled = |n: u8| enrolled(g.group, n);
    let general = hex::encode(g.general);

    // Mina's first list sends the Group's local genesis.
    let mina_root = folder();
    let mut mina =
        Profile::open(mina_root.path(), [7; 16], endpoint.clone(), enrolled(MINA)).unwrap();
    group(&mut mina).await;

    // Jo and Kim run once: a list and a watch enroll their devices.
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
        people.push(Person {
            root,
            p: Some(p),
            handle,
            member: id(&row["myMemberId"]),
            profile,
            n,
            group: g.group,
            _watch: Some(watch),
        });
    }
    let kim = people.pop().unwrap();
    let jo = people.pop().unwrap();
    World {
        data,
        group: g.group,
        general: g.general,
        cert,
        running: Some(running),
        addr,
        _mina: (mina_root, mina),
        jo,
        kim,
        legacy,
    }
}

impl World {
    fn endpoint(&self) -> &spaces_client::Endpoint {
        &self.running.as_ref().unwrap().0
    }
    async fn book(&self, n: u8) -> Book {
        book(self.endpoint(), n, self.group).await
    }
    /// Stop the server, run `offline` on its data, and serve it again at
    /// the same address.
    async fn restart(&mut self, offline: impl FnOnce(&std::path::Path)) {
        let (_, stop, task) = self.running.take().unwrap();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        offline(self.data.path());
        self.running = Some(
            self.cert
                .serve(
                    self.addr,
                    Service::open(self.data.path()).unwrap(),
                    key(2).public_key(),
                )
                .await,
        );
    }
    async fn finish(self) {
        let World {
            running,
            jo,
            kim,
            _mina,
            ..
        } = self;
        drop((jo, kim, _mina));
        let (_, stop, task) = running.unwrap();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

async fn remove(person: &mut Person, op: &str, bot: Id) {
    let info = call(
        person.p.as_mut().unwrap(),
        "groups.info",
        json!({"groupId":person.handle}),
    )
    .await
    .unwrap();
    call(
        person.p.as_mut().unwrap(),
        "groups.bots.remove",
        json!({"groupId":person.handle,"opId":op,"expectedRevision":info["revision"],
            "botId":hex::encode(bot)}),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_between_two_members_bots_verifies_both_ways_and_after_a_restart() {
    let mut w = world().await;
    let jo_bot = register(&mut w.jo, "bot-1", "Bot Jo").await;
    let kim_bot = register(&mut w.kim, "bot-1", "Bot Kim").await;
    let e = w.endpoint().clone();
    let jo_bot_key = w.jo.bot_key(&e, jo_bot);

    // Jo asks Jo's bot; it passes to Kim's bot.
    let slip = Slip {
        group: w.group,
        request: REQUEST,
        asker: w.jo.member,
        bot: jo_bot,
        place: w.general,
        question: [6; 16],
        at: 1,
    }
    .signed_with(&key(JO))
    .unwrap();
    let res = resource("calendar");
    let pass = Step {
        group: w.group,
        request: REQUEST,
        previous: link(&slip),
        action: Move::Pass {
            from: jo_bot,
            to: kim_bot,
            ability: "free_busy".into(),
            resource: res,
            input: Values::default().digest(w.group, REQUEST, "free_busy", &res),
        },
    }
    .signed_with(&jo_bot_key)
    .unwrap();
    let steps = vec![pass];

    // Kim's client checks Jo's bot's pass with the key Jo's client bound.
    let at_kim = w.book(KIM).await;
    assert_eq!(at_kim.bot(jo_bot), Some(jo_bot_key.public_key()));
    assert_eq!(at_kim.bot(w.legacy), None, "nobody bound it");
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
    let at_jo = w.book(JO).await;
    assert_eq!(
        at_jo.bot(kim_bot),
        Some(w.kim.bot_key(&e, kim_bot).public_key())
    );
    let mine = verify_chain(&slip, &steps, &at_jo).unwrap();
    assert_eq!(back.step, mine.head());
    assert_eq!(mine.current_bot(), kim_bot);

    // A server restart keeps the bindings.
    w.restart(|_| {}).await;
    assert!(verify_chain(&slip, &steps, &w.book(KIM).await).is_ok());

    // Once Jo removes Jo's bot, its pass no longer verifies anywhere.
    remove(&mut w.jo, "remove-1", jo_bot).await;
    let at_kim = w.book(KIM).await;
    assert_eq!(at_kim.bot(jo_bot), None);
    assert!(verify_chain(&slip, &steps, &at_kim).is_err());
    w.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_lost_before_a_restart_is_caught_up_when_the_bot_polls() {
    let mut w = world().await;
    let kim_bot = register(&mut w.kim, "bot-1", "Bot Kim").await;
    assert!(w.book(JO).await.bot(kim_bot).is_some());

    // As if the bind never reached the server: neither side has it, and
    // Kim's client starts again.
    let group = w.group;
    w.restart(|data| {
        let db = rusqlite::Connection::open(
            data.join("spaces")
                .join(hex::encode(group))
                .join("space.sqlite"),
        )
        .unwrap();
        db.execute("DELETE FROM bot_key_proofs", []).unwrap();
    })
    .await;
    let e = w.endpoint().clone();
    w.kim.offline(&e, |root| {
        rusqlite::Connection::open(root.join("client.sqlite"))
            .unwrap()
            .execute("DELETE FROM bot_key_binds", [])
            .unwrap()
    });
    assert_eq!(w.book(JO).await.bot(kim_bot), None, "lost");

    // The bot's next poll binds it again.
    call(
        w.kim.p.as_mut().unwrap(),
        "groups.bots.mentions",
        json!({"groupId":w.kim.handle,"botId":hex::encode(kim_bot)}),
    )
    .await
    .unwrap();
    assert_eq!(
        w.book(JO).await.bot(kim_bot),
        Some(w.kim.bot_key(&e, kim_bot).public_key())
    );
    w.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_personal_bots_key_is_readable_once_admitted_and_gone_once_removed() {
    let mut w = world().await;
    let general = hex::encode(w.general);
    let at = json!({"groupId": w.kim.handle});
    let roster = call(
        w.kim.p.as_mut().unwrap(),
        "groups.personal.list",
        at.clone(),
    )
    .await
    .unwrap();
    let add = json!({"groupId": w.kim.handle, "channelId": general, "mousseBotId": "bot-notes",
        "opId": "add-1", "snapshotId": roster["snapshotId"], "rolesVersion": roster["rolesVersion"],
        "digest": "d".repeat(64),
        "admission": {"owner": hex::encode(w.kim.member), "name": "Notes", "about": "",
            "skills": [], "grants": []}});
    let added = call(w.kim.p.as_mut().unwrap(), "groups.personal.add", add)
        .await
        .unwrap();
    let bot = id(&added["botId"]);

    // Admitted: Jo's client reads its key, bound by Kim's device.
    let e = w.endpoint().clone();
    let notes_key = w.kim.bot_key(&e, bot).public_key();
    assert_eq!(w.book(JO).await.bot(bot), Some(notes_key));

    // Removed: gone.
    remove(&mut w.kim, "remove-notes", bot).await;
    assert_eq!(w.book(JO).await.bot(bot), None);
    w.finish().await;
}
