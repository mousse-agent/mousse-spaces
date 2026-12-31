//! One connection kept between requests ([`spaces_client::Kept`]), against a
//! real server behind a wire that counts connections and can be cut.
use super::{live::heard, *};
use spaces_client::{Ahead, Client, Kept, SignIn, SigningIn};
use std::{
    net::Ipv6Addr,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    },
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

/// Passes bytes on between clients and the server.
struct Wire {
    opened: AtomicUsize,
    open: AtomicUsize,
    /// Every connection up to this one is closed.
    cut: watch::Sender<usize>,
    /// Every connection up to this one stays open and passes nothing on.
    silent: watch::Sender<usize>,
    /// Every connection up to this one passes on no answers.
    unanswered: watch::Sender<usize>,
}

impl Wire {
    fn start(listener: TcpListener, server: SocketAddr) -> Arc<Self> {
        let wire = Arc::new(Self {
            opened: AtomicUsize::new(0),
            open: AtomicUsize::new(0),
            cut: watch::channel(0).0,
            silent: watch::channel(0).0,
            unanswered: watch::channel(0).0,
        });
        let shared = wire.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (wire, n) = (shared.clone(), shared.opened.fetch_add(1, SeqCst) + 1);
                let mut cut = wire.cut.subscribe();
                let mut silent = [wire.silent.subscribe(), wire.silent.subscribe()];
                let mut unanswered = wire.unanswered.subscribe();
                wire.open.fetch_add(1, SeqCst);
                tokio::spawn(async move {
                    let server = TcpStream::connect(server).await.unwrap();
                    let (mut from_client, mut to_client) = client.into_split();
                    let (mut from_server, mut to_server) = server.into_split();
                    let [up, down] = &mut silent;
                    let requests = async {
                        tokio::select! {
                            _ = tokio::io::copy(&mut from_client, &mut to_server) => {}
                            () = reached(up, n) => std::future::pending().await,
                        }
                    };
                    let answers = async {
                        tokio::select! {
                            _ = tokio::io::copy(&mut from_server, &mut to_client) => {}
                            () = reached(down, n) => std::future::pending().await,
                            () = reached(&mut unanswered, n) => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        () = requests => {}
                        () = answers => {}
                        () = reached(&mut cut, n) => {}
                    }
                    wire.open.fetch_sub(1, SeqCst);
                });
            }
        });
        wire
    }

    fn opened(&self) -> usize {
        self.opened.load(SeqCst)
    }

    fn cut(&self) {
        self.cut.send(self.opened()).unwrap();
    }

    fn silence(&self) {
        self.silent.send(self.opened()).unwrap();
    }

    fn hold_answers(&self) {
        self.unanswered.send(self.opened()).unwrap();
    }

    /// Wait until only `n` connections are open.
    async fn left_open(&self, n: usize) {
        timeout(Duration::from_secs(5), async {
            while self.open.load(SeqCst) != n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the connections did not close");
    }
}

async fn reached(last: &mut watch::Receiver<usize>, n: usize) {
    let _ = last.wait_for(|last| *last >= n).await;
}

/// A server behind a [`Wire`]. The server checks the port that clients name,
/// so both listen at the same one.
async fn wired(keys: &Keys, root: &Path) -> (Running, Endpoint, Arc<Wire>) {
    for _ in 0..20 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let inner = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), address.port());
        if std::net::TcpListener::bind(inner).is_err() {
            continue;
        }
        let server = Server::bind_public(
            inner,
            "127.0.0.1",
            Service::open(root).unwrap(),
            keys.cert.clone(),
            keys.tls.clone(),
            key(1),
            key(2).public_key(),
        )
        .await
        .unwrap();
        let spki = pin(&keys.cert).unwrap();
        let endpoint = Endpoint::pinned(address, keys.ca.clone(), spki, key(1).public_key());
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(server.run(async move {
            let _ = rx.await;
        }));
        let server = Running {
            endpoint: endpoint.clone(),
            stop,
            task,
        };
        return (server, endpoint, Wire::start(listener, inner));
    }
    panic!("no port free at both addresses");
}

/// One device in one Group, and the place for its connection.
struct Device {
    endpoint: Endpoint,
    key: SoftwareKey,
    group: Id,
    kept: Kept,
}

impl SignIn<SoftwareKey> for Device {
    fn sign_in(&self) -> SigningIn<'_, SoftwareKey> {
        Box::pin(async {
            let opened = self.endpoint.open_with_signer(&self.key, self.group).await;
            opened.map(|client| client.keep(&self.kept, &self.endpoint, self))
        })
    }
}

impl Device {
    fn new(endpoint: &Endpoint, key: SoftwareKey, group: Id) -> Self {
        Self {
            endpoint: endpoint.clone(),
            key,
            group,
            kept: Kept::default(),
        }
    }

    /// The kept connection, or a new one.
    async fn client(&self) -> Client<'_> {
        let kept = self
            .kept
            .take(&self.endpoint, &self.key, self.group, self)
            .await;
        match kept {
            Some(client) => client,
            None => self.sign_in().await.unwrap(),
        }
    }
}

struct Atlas {
    group: Id,
    general: Id,
    jo: Id,
}

/// Mina's Group with Jo in it.
fn atlas(root: &Path) -> Atlas {
    let mut store = Service::open(root).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let jo = store
        .session(g.group, &key(3))
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                admin: false,
                key: key(4).public_key(),
            },
        )
        .unwrap()
        .id;
    Atlas {
        group: g.group,
        general: g.general,
        jo,
    }
}

async fn say(client: &mut Client<'_>, channel: Id, text: &str) -> Result<u64, Error> {
    let draft = client.prepare(channel, text)?;
    let sent = client.transmit(&draft).await?;
    Ok(sent.acknowledge().await?.seq)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_one_after_another_use_one_connection() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    for n in 1..=5 {
        let mut client = mina.client().await;
        assert_eq!(say(&mut client, g.general, "Hello").await, Ok(n));
        drop(client);
        let page = mina.client().await.list(&newest(g.general)).await.unwrap();
        assert_eq!(page.head, n);
    }
    assert_eq!(wire.opened(), 1);

    // Another device, account or Group has a place of its own.
    let jo = Device::new(&e, key(4), g.group);
    assert_eq!(jo.client().await.member(), g.jo);
    assert_eq!(wire.opened(), 2);
    // A place never hands out a connection for another device, Group or server.
    let kept = &mina.kept;
    assert!(kept.take(&e, &jo.key, g.group, &jo).await.is_none());
    drop(mina.client().await);
    assert!(kept.take(&e, &mina.key, [9; 16], &mina).await.is_none());
    drop(mina.client().await);
    let mut other = e.clone();
    other.server = key(9).public_key();
    assert!(kept.take(&other, &mina.key, g.group, &mina).await.is_none());

    // It ends with its place, also when it is out at that moment.
    drop(mina.client().await);
    drop(mina);
    wire.left_open(1).await;
    let Device {
        endpoint,
        key,
        group,
        kept,
    } = jo;
    let again = Device::new(&endpoint, key, group);
    let client = kept.take(&endpoint, &again.key, group, &again).await;
    let client = client.expect("a kept connection");
    drop(kept);
    drop(client);
    wire.left_open(0).await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_device_or_member_is_refused_on_the_next_request() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina_key = key(3);
    let mut mina = e.open(&mina_key, g.group).await.unwrap();
    let request = e.add_device(&key(5), g.group, g.jo).await.unwrap();
    let jo = Device::new(&e, key(4), g.group);
    let approve = Action::ApproveDevice {
        request: request.id,
        applicant: request.applicant,
    };
    jo.client().await.command([7; 16], approve).await.unwrap();
    let laptop = Device::new(&e, key(5), g.group);
    for device in [&jo, &laptop] {
        device.client().await.group_info().await.unwrap();
    }
    let opened = wire.opened();

    // Jo removes the laptop, whose connection is kept.
    let member = g.jo;
    let device = laptop.client().await.device_id();
    let revoke = Action::Revoke { member, device };
    jo.client().await.command([8; 16], revoke).await.unwrap();
    let refused = laptop.client().await.list(&newest(g.general)).await;
    assert!(matches!(refused, Err(Error::Denied)));
    // The refusal was the answer: nothing was asked again.
    assert_eq!(wire.opened(), opened);
    // That connection is not used again, and a new one is refused too.
    assert!(matches!(laptop.sign_in().await, Err(Error::Denied)));

    // Mina removes Jo, whose connection is kept.
    let opened = wire.opened();
    mina.group_info().await.unwrap();
    let remove = Action::RemoveMember(g.jo);
    mina.command([9; 16], remove).await.unwrap();
    let mut client = jo.client().await;
    assert_eq!(say(&mut client, g.general, "Hi").await, Err(Error::Denied));
    drop(client);
    assert_eq!(wire.opened(), opened);
    assert!(matches!(jo.sign_in().await, Err(Error::Denied)));
    assert_eq!(mina.list(&newest(g.general)).await.unwrap().head, 0);
    drop(mina);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_needs_one_while_it_is_out_makes_a_new_one() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    drop(mina.client().await);
    let mut first = mina.client().await;
    let mut second = mina.client().await;
    assert_eq!(wire.opened(), 2);
    second.group_info().await.unwrap();
    first.group_info().await.unwrap();
    // One of the two stays.
    drop(first);
    drop(second);
    wire.left_open(1).await;
    mina.client().await.group_info().await.unwrap();
    assert_eq!(wire.opened(), 2);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_with_a_missing_answer_or_an_error_is_not_put_back() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);

    // Nobody read the answer to this send.
    let mut client = mina.client().await;
    let draft = client.prepare(g.general, "First").unwrap();
    let _unread = client.transmit(&draft).await.unwrap();
    drop(client);
    wire.left_open(0).await;

    // Nobody waited for the answer to this read.
    let mut client = mina.client().await;
    assert_eq!(wire.opened(), 2);
    client.group_info().await.unwrap();
    wire.silence();
    let ask = newest(g.general);
    let read = client.list(&ask);
    let gone = timeout(Duration::from_millis(100), read).await;
    assert!(gone.is_err());
    drop(client);
    let mut client = mina.client().await;
    assert_eq!(wire.opened(), 3);

    // This one was refused.
    let unknown = client.list(&newest([9; 16])).await;
    assert!(matches!(unknown, Err(Error::Denied)));
    drop(client);
    let page = mina.client().await.list(&newest(g.general)).await.unwrap();
    assert_eq!((wire.opened(), page.head), (4, 1));
    wire.cut();
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_answer_brings_a_newer_version() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    let phone_key = key(3);
    let mut phone = e.open(&phone_key, g.group).await.unwrap();
    let start = mina.client().await.revision().await.unwrap();
    let opened = wire.opened();
    let mut op = 20;
    let mut change = async || {
        op += 1;
        let channel = Action::Private(format!("Notes {op}"));
        phone.command([op; 16], channel).await.unwrap();
    };

    // Each of these is the first on a connection signed in at an older version.
    change().await;
    assert_eq!(mina.client().await.revision().await, Ok(start + 1));
    change().await;
    let mut client = mina.client().await;
    client.channel_state(g.general).await.unwrap();
    assert_eq!(say(&mut client, g.general, "Hello").await, Ok(1));
    drop(client);
    change().await;
    let named = Action::Private("Plans".into());
    mina.client().await.command([40; 16], named).await.unwrap();
    // A reviewed version that is newer than the one of the sign-in.
    let mut client = mina.client().await;
    let plan = Action::Private("Budget".into());
    let saved = client.prepare_command_at([41; 16], start + 4, plan);
    let sent = client.transmit_command(&saved.unwrap()).await.unwrap();
    sent.acknowledge().await.unwrap();
    drop(client);

    // The pages of one read are of one version.
    drop(phone);
    let mut phone = e.open(&phone_key, g.group).await.unwrap();
    let mut client = mina.client().await;
    let first = client.members(None, 1).await.unwrap();
    assert_eq!(first.revision, start + 5);
    let late = Action::Private("Late".into());
    phone.command([42; 16], late).await.unwrap();
    assert_eq!(client.members(first.next, 1).await, Err(Error::Stale));
    drop(client);
    assert_eq!(wire.opened(), opened + 1);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_on_a_lost_connection_is_asked_once_more() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    mina.client().await.group_info().await.unwrap();

    // The network is gone and nothing tells this computer.
    wire.silence();
    let mut client = mina.client().await;
    let began = std::time::Instant::now();
    client.group_info().await.unwrap();
    assert!(began.elapsed() < Duration::from_secs(5));
    assert_eq!(wire.opened(), 2);
    // The new one is kept in its place.
    drop(client);
    mina.client().await.group_info().await.unwrap();
    assert_eq!(wire.opened(), 2);

    // The new connection is lost too: that is the end of it.
    let mut client = mina.client().await;
    client.group_info().await.unwrap();
    wire.cut();
    assert_eq!(client.group_info().await, Err(Error::Transport));
    assert_eq!(wire.opened(), 2);
    drop(client);
    mina.client().await.group_info().await.unwrap();
    assert_eq!(wire.opened(), 3);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_or_a_change_is_never_sent_twice() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    mina.client().await.group_info().await.unwrap();
    // Until it no longer counts as heard just now.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // On a silent connection it is not sent before the server was heard: it
    // goes out once, on a new one.
    wire.silence();
    let mut client = mina.client().await;
    assert_eq!(say(&mut client, g.general, "First").await, Ok(1));
    assert_eq!(wire.opened(), 2);
    drop(client);

    // Its answer is lost: that is said, and nothing is sent again.
    let mut client = mina.client().await;
    client.group_info().await.unwrap();
    wire.hold_answers();
    let draft = client.prepare(g.general, "Second").unwrap();
    let sent = client.transmit(&draft).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    wire.cut();
    assert_eq!(sent.acknowledge().await.err(), Some(Error::Transport));
    drop(client);
    assert_eq!(wire.opened(), 2);
    let mut client = mina.client().await;
    assert_eq!(client.list(&newest(g.general)).await.unwrap().head, 2);
    // The saved one goes again and gets its first receipt.
    let again = client.transmit(&draft).await.unwrap();
    assert_eq!(again.acknowledge().await.unwrap().seq, 2);

    // A change the same way.
    let version = client.revision().await.unwrap();
    let action = Action::Private("Notes".into());
    let saved = client.prepare_command_at([7; 16], version, action).unwrap();
    wire.hold_answers();
    let sent = client.transmit_command(&saved).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    wire.cut();
    assert_eq!(sent.acknowledge().await, Err(Error::Transport));
    drop(client);
    assert_eq!(wire.opened(), 3);
    let mut client = mina.client().await;
    assert_eq!(client.revision().await, Ok(version + 1));
    assert!(client.command_status(&saved).await.unwrap().is_some());
    server.shutdown().await;
}

/// Whoever writes looked at the kept connection, whose server had everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_goes_to_a_server_that_went_back_to_an_older_version() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let keys = Keys::generate();
    let server = keys.start(root.path()).await;
    let e = server.endpoint.clone();
    let spaces_client::Address::Socket(address) = e.address else {
        panic!("a socket address");
    };
    let mina = Device::new(&e, key(3), g.group);
    mina.client().await.group_info().await.unwrap();
    let mut client = mina.client().await;
    server.shutdown().await;
    // Until it no longer counts as heard just now.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let live = Default::default();
    let server = keys.serve_with(address, root.path(), live, true).await;
    let sent = say(&mut client, g.general, "Hello").await;
    assert_eq!(sent, Err(Error::ServerUpdateRequired));
    drop(client);
    server.shutdown().await;
    let server = keys.start_at(address, root.path()).await;
    let page = mina.client().await.list(&newest(g.general)).await.unwrap();
    assert_eq!(page.head, 0);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_server_gets_a_new_sign_in() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let keys = Keys::generate();
    let server = keys.start(root.path()).await;
    let e = server.endpoint.clone();
    let spaces_client::Address::Socket(address) = e.address else {
        panic!("a socket address");
    };
    let mina = Device::new(&e, key(3), g.group);
    mina.client().await.group_info().await.unwrap();
    server.shutdown().await;
    let server = keys.start_at(address, root.path()).await;
    let mut client = mina.client().await;
    // As the app does before a send.
    client.channel_state(g.general).await.unwrap();
    assert_eq!(say(&mut client, g.general, "Hello").await, Ok(1));
    drop(client);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_request_leaves_the_watch_alone() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    drop(mina.client().await);
    // A connection becomes a watch and never goes back to the place.
    let from = [(g.general, None)];
    let (mut watch, _) = mina.client().await.watch(&from, None).await.unwrap();
    let refused = mina.client().await.list(&newest([9; 16])).await;
    assert!(matches!(refused, Err(Error::Denied)));
    assert_eq!(wire.opened(), 2);
    let mut client = mina.client().await;
    assert_eq!(say(&mut client, g.general, "Hello").await, Ok(1));
    assert_eq!(heard(&mut watch, 1).await.unwrap(), [(1, "Hello".into())]);
    drop((client, watch));
    server.shutdown().await;
}

/// A device that left may read the receipt of its leaving, on a connection
/// signed in as one that left. The kept one was not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_left_still_finds_its_receipt() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, _wire) = wired(&Keys::generate(), root.path()).await;
    let jo = Device::new(&e, key(4), g.group);
    let mut client = jo.client().await;
    let version = client.revision().await.unwrap();
    let saved = client
        .prepare_command_at([7; 16], version, Action::RemoveMember(g.jo))
        .unwrap();
    drop(client);
    let kept = jo.client().await;
    let mut other = jo.client().await;
    let left = other.transmit_command(&saved).await.unwrap();
    left.acknowledge().await.unwrap();
    drop(other);
    drop(kept);
    let mut client = jo.client().await;
    client.command_status(&saved).await.unwrap();
    server.shutdown().await;
}

/// Reads sent together give what they give one by one, each checked. Their
/// answers are for the reads right after them only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_sent_together_are_of_one_version_and_used_once() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    let phone_key = key(3);
    let mut phone = e.open(&phone_key, g.group).await.unwrap();
    let mut op = 20;
    let mut change = async || {
        op += 1;
        let channel = Action::Private(format!("Notes {op}"));
        phone.command([op; 16], channel).await.unwrap();
    };
    let both = [Ahead::Directory, Ahead::Channel(g.general)];

    let mut client = mina.client().await;
    let opened = wire.opened();
    let start = client.revision().await.unwrap();
    client.read_ahead(&both).await;
    let d = client.group_directory().await.unwrap();
    let info = client.channel_info(g.general).await.unwrap();
    assert_eq!((d.settings.revision, info.revision), (start, start));
    assert_eq!((d.members.len(), info.member_ids.len()), (2, 2));

    // The Group changes after the first question. The rest of that batch is
    // thrown away and the whole directory is read again.
    client.read_ahead(&[Ahead::Group, both[1]]).await;
    client.skip_ahead().await.unwrap();
    change().await;
    let d = client.group_directory().await.unwrap();
    assert_eq!((d.settings.revision, d.channels.len()), (start + 1, 2));
    let info = client.channel_info(g.general).await.unwrap();
    assert_eq!(info.revision, start + 1);

    // A page past the first, and a send, wait for the answers before them.
    client.read_ahead(&[Ahead::Directory]).await;
    assert_eq!(client.members(None, 1).await.unwrap().items.len(), 1);
    assert_eq!(say(&mut client, g.general, "Hello").await, Ok(1));
    assert_eq!(client.group_directory().await, Ok(d));

    // An answer nobody took is not there for the next client.
    client.read_ahead(&both).await;
    client.skip_ahead().await.unwrap();
    drop(client);
    change().await;
    let mut client = mina.client().await;
    let d = client.group_directory().await.unwrap();
    assert_eq!((d.settings.revision, d.channels.len()), (start + 2, 3));
    assert_eq!(wire.opened(), opened);

    // One that is still to come closes the connection.
    client.read_ahead(&both).await;
    drop(client);
    mina.client().await.group_info().await.unwrap();
    assert_eq!(wire.opened(), opened + 1);
    drop(phone);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_sent_together_on_a_lost_connection_are_all_asked_once_more() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina = Device::new(&e, key(3), g.group);
    let both = [Ahead::Directory, Ahead::Channel(g.general)];
    // Closed, or lost without a sign.
    for (n, lose) in [Wire::cut, Wire::silence].into_iter().enumerate() {
        drop(mina.client().await);
        lose(&wire);
        let mut client = mina.client().await;
        client.read_ahead(&both).await;
        assert_eq!(client.group_directory().await.unwrap().members.len(), 2);
        let info = client.channel_info(g.general).await.unwrap();
        assert_eq!(info.member_ids.len(), 2);
        assert_eq!(wire.opened(), n + 2);
    }
    wire.cut();
    server.shutdown().await;
}

/// Each question is checked like any other: a refused one is the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_ends_the_reads_sent_with_it() {
    let root = tempfile::tempdir().unwrap();
    let g = atlas(root.path());
    let (server, e, wire) = wired(&Keys::generate(), root.path()).await;
    let mina_key = key(3);
    let mut mina = e.open(&mina_key, g.group).await.unwrap();
    let jo = Device::new(&e, key(4), g.group);
    let general = Ahead::Channel(g.general);
    drop(jo.client().await);
    let opened = wire.opened();

    // Not a channel Jo can read, between two that Jo can.
    let mut client = jo.client().await;
    let hidden = Ahead::Channel([9; 16]);
    client
        .read_ahead(&[Ahead::Directory, hidden, general])
        .await;
    client.group_directory().await.unwrap();
    assert_eq!(client.channel_info([9; 16]).await, Err(Error::Denied));
    assert!(client.channel_info(g.general).await.is_err());
    drop(client);

    // Jo is removed while the connection is kept: nothing of it is answered.
    drop(jo.client().await);
    assert_eq!(wire.opened(), opened + 1);
    let remove = Action::RemoveMember(g.jo);
    mina.command([9; 16], remove).await.unwrap();
    let mut client = jo.client().await;
    client.read_ahead(&[Ahead::Directory, general]).await;
    assert_eq!(client.group_directory().await, Err(Error::Denied));
    assert_eq!(wire.opened(), opened + 1);
    drop((client, mina));
    server.shutdown().await;
}
