//! No fixed number of devices can be live or connected at once.
use super::{
    live::{heard, next},
    *,
};
use spaces_client::{Client, LiveEvent, Subscription};
use spaces_core::wire::messages::Place;
use tokio::net::TcpStream;

/// Above every count a server used to allow: 8 live devices, 16 sockets and
/// the 64 places for sockets that have not signed in.
const PEOPLE: usize = 72;

/// A distinct key for person or bot `n`.
fn nth(n: usize) -> SoftwareKey {
    let mut secret = [0x33; 32];
    secret[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}

struct Crowd {
    server: Running,
    group: Id,
    general: Id,
    ids: Vec<Id>,
}

async fn crowd(root: &Path) -> Crowd {
    let mut store = Service::open(root).unwrap();
    let g = store.create(&nth(0), [1; 16], "Atlas", "Person 0").unwrap();
    let owner = store.session(g.group, &nth(0)).unwrap();
    let mut ids = vec![g.owner];
    for n in 1..PEOPLE {
        let mut op = [2; 16];
        op[..8].copy_from_slice(&(n as u64).to_be_bytes());
        let admit = Command::Admit {
            display: format!("Person {n}"),
            admin: false,
            key: nth(n).public_key(),
        };
        ids.push(owner.apply(op, n as u64, admit).unwrap().id);
    }
    drop(store);
    Crowd {
        server: Keys::generate().start(root).await,
        group: g.group,
        general: g.general,
        ids,
    }
}

impl Crowd {
    /// Device `n`, live from a place on, or from the first message.
    async fn live(&self, n: usize, from: Option<Place>) -> Subscription {
        let key = nth(n);
        let client = self.server.endpoint.open(&key, self.group).await.unwrap();
        let from = [(self.general, Some(from.unwrap_or_default()))];
        let watched = client.watch(&from, None).await;
        let live = watched.unwrap_or_else(|e| panic!("device {n} is refused: {e:?}"));
        live.0
    }
}

async fn post(client: &mut Client<'_>, channel: Id, text: &str) {
    let draft = client.prepare(channel, text).unwrap();
    let sent = client.transmit(&draft).await.unwrap();
    sent.acknowledge().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_device_stays_live_and_hears_every_message() {
    let root = tempfile::tempdir().unwrap();
    let crowd = crowd(root.path()).await;
    let mut subs = Vec::new();
    for n in 0..PEOPLE {
        subs.push(crowd.live(n, None).await);
    }
    // All of them are live, and a request session still gets in.
    let owner = nth(0);
    let mut writer = crowd
        .server
        .endpoint
        .open(&owner, crowd.group)
        .await
        .unwrap();
    post(&mut writer, crowd.general, "one").await;
    let mut read = Place::default();
    for sub in &mut subs {
        match next(sub).await.unwrap() {
            LiveEvent::Messages { posts, place, .. } if posts[0].seq == 1 => read = place,
            _ => panic!("expected the first message"),
        }
    }

    // A device that drops comes back beside the others and misses nothing.
    drop(subs.remove(9));
    post(&mut writer, crowd.general, "two").await;
    subs.insert(9, crowd.live(9, Some(read)).await);
    // Removing one person ends that device alone.
    let gone = Action::RemoveMember(crowd.ids[40]);
    writer.command([9; 16], gone).await.unwrap();
    post(&mut writer, crowd.general, "three").await;
    for (n, sub) in subs.iter_mut().enumerate() {
        let both = heard(sub, 2).await;
        match n {
            40 => assert_eq!(both, Err(Error::Denied)),
            _ => {
                let expected = vec![(2, "two".into()), (3, "three".into())];
                assert_eq!(both, Ok(expected), "device {n}");
            }
        }
    }
    crowd.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sockets_that_never_sign_in_do_not_end_live_devices() {
    let root = tempfile::tempdir().unwrap();
    let crowd = crowd(root.path()).await;
    let mut sub = crowd.live(1, None).await;
    let owner = nth(0);
    let mut writer = crowd
        .server
        .endpoint
        .open(&owner, crowd.group)
        .await
        .unwrap();
    let mut silent = Vec::new();
    let spaces_client::Address::Socket(address) = crowd.server.endpoint.address else {
        panic!("the test server has a socket address");
    };
    for _ in 0..80 {
        let stream = TcpStream::connect(address);
        silent.push(stream.await.unwrap());
    }
    post(&mut writer, crowd.general, "still here").await;
    let told = heard(&mut sub, 1).await.unwrap();
    assert_eq!(told, [(1, "still here".into())]);
    // Once the silent sockets go, new devices get in.
    drop(silent);
    crowd.live(2, None).await;
    crowd.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dozen_bots_are_asked_and_everyone_live_hears_each_answer() {
    const BOTS: usize = 12;
    let root = tempfile::tempdir().unwrap();
    let crowd = crowd(root.path()).await;
    let owner = nth(0);
    let mut writer = crowd
        .server
        .endpoint
        .open(&owner, crowd.group)
        .await
        .unwrap();
    let mut bots = Vec::new();
    for n in 0..BOTS {
        let register = Action::RegisterBot {
            name: format!("Bot {n}"),
            key: nth(1_000 + n).public_key(),
            owner: crowd.ids[0],
        };
        let mut op = [6; 16];
        op[0] = n as u8;
        let bot = writer.command(op, register).await.unwrap().unwrap();
        // Everyone may ask it: the signed setting an editor saves.
        let grant = Action::SetAnswerRight {
            bot,
            right: spaces_core::rights::AnswerRight {
                everyone: true,
                roles: vec![],
                people: vec![],
            },
        };
        let mut op = [7; 16];
        op[0] = n as u8;
        writer.command(op, grant).await.unwrap();
        bots.push(bot);
    }
    let mut subs = Vec::new();
    for n in 1..=20 {
        subs.push(crowd.live(n, None).await);
    }
    bots.sort_unstable();
    let ask = writer
        .prepare_mentioning(crowd.general, "Everyone, report", bots)
        .unwrap();
    let sent = writer.transmit(&ask).await.unwrap();
    sent.acknowledge().await.unwrap();
    // Every bot is connected at the same time, beside the people.
    let keys: Vec<_> = (0..BOTS).map(|n| nth(1_000 + n)).collect();
    let mut runners = Vec::new();
    for key in &keys {
        let endpoint = &crowd.server.endpoint;
        runners.push(endpoint.open_bot(key, crowd.group).await.unwrap());
    }
    for (n, runner) in runners.iter_mut().enumerate() {
        let asked = runner.mentions(0, None, false).await.unwrap();
        assert_eq!(asked.rows.len(), 1, "bot {n}");
        let answer = runner
            .prepare_reply(crowd.general, &format!("Bot {n} here"), vec![], None)
            .unwrap();
        let sent = runner
            .transmit(&answer, &super::bots::to(ask.id()))
            .await
            .unwrap();
        sent.acknowledge().await.unwrap();
    }
    let answers = (0..BOTS).map(|n| (n as u64 + 2, format!("Bot {n} here")));
    let all = [(1, "Everyone, report".into())].into_iter().chain(answers);
    let all: Vec<_> = all.collect();
    for sub in &mut subs {
        assert_eq!(heard(sub, all.len()).await.unwrap(), all);
    }
    crowd.server.shutdown().await;
}
