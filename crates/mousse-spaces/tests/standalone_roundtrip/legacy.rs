//! A fixture that answers `hello` and `auth` exactly as a server from before
//! the retention floor (c6900c3) does: `hello` decodes fields 1 and 2 and then
//! requires the map to end, so field 3 is refused with `access_denied` and the
//! socket closes. It records each `hello` it receives. Switches let it accept
//! field 3 (a server upgraded in place), accept at most 16 names there (a
//! server from before `hello-names-v1`) or sign its challenge with the wrong
//! key (a downgrade attempt by something that is not the server).
use super::*;
use futures_util::{SinkExt, StreamExt};
use mousse_net_core::cbor::{Fields, Value};
use spaces_core::wire::{
    pack, text, Challenge, Frame, FEATURE_HELLO_NAMES, FEATURE_READ_SYNC, PATH, PROTOCOL,
};
use std::sync::{
    atomic::{AtomicBool, Ordering::SeqCst},
    Arc, Mutex,
};
use tokio::net::TcpListener;
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    },
    TlsAcceptor,
};
use tokio_tungstenite::tungstenite::{
    handshake::server::{Request, Response},
    Message,
};

#[derive(Default)]
struct Fixture {
    /// The fields each `hello` carried, in arrival order.
    hellos: Mutex<Vec<Vec<u64>>>,
    /// Accept hello field 3, like a server upgraded in place.
    modern: AtomicBool,
    /// Accept hello field 3 with at most 16 names, as servers from before
    /// `hello-names-v1` do.
    capped: AtomicBool,
    /// The number of names each `hello` field 3 carried.
    names: Mutex<Vec<usize>>,
    /// Feature names the challenge echoes in field 2.
    echo: Mutex<Vec<&'static str>>,
    /// Sign the challenge with a key other than the pinned server key.
    forge: AtomicBool,
    /// Take the next sign-in for a bot's.
    bot: AtomicBool,
}
impl Fixture {
    fn hellos(&self) -> Vec<Vec<u64>> {
        self.hellos.lock().unwrap().clone()
    }
}

async fn old_server(keys: &Keys) -> (Endpoint, Arc<Fixture>) {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(keys.cert.clone())],
        PrivatePkcs8KeyDer::from(keys.tls.clone()).into(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint::pinned(
        listener.local_addr().unwrap(),
        keys.ca.clone(),
        pin(&keys.cert).unwrap(),
        key(1).public_key(),
    );
    let fixture = Arc::new(Fixture::default());
    let state = fixture.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let state = state.clone();
            tokio::spawn(async move {
                let tls = acceptor.accept(tcp).await.unwrap();
                let upgrade = |r: &Request, mut response: Response| {
                    assert_eq!(r.uri().path(), PATH);
                    response
                        .headers_mut()
                        .insert("sec-websocket-protocol", PROTOCOL.parse().unwrap());
                    Ok(response)
                };
                let mut ws = tokio_tungstenite::accept_hdr_async(tls, upgrade)
                    .await
                    .unwrap();
                let reply = |id, group, kind: &str, body| {
                    Message::Binary(
                        Frame {
                            kind: kind.into(),
                            id,
                            group,
                            body,
                        }
                        .encode()
                        .into(),
                    )
                };
                let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                    return;
                };
                let hello = Frame::decode(&raw).unwrap();
                assert_eq!(hello.kind, "hello");
                let Value::Map(fields) = mousse_net_core::cbor::decode(&hello.body).unwrap() else {
                    panic!("hello body is a map");
                };
                state
                    .hellos
                    .lock()
                    .unwrap()
                    .push(fields.iter().map(|(k, _)| *k).collect());
                let mut f = Fields::decode(&hello.body).unwrap();
                let client = f.fixed(1).unwrap();
                f.array(2).unwrap();
                let names = f.optional(3).map(|names| match names {
                    Value::Array(names) => names.len(),
                    other => panic!("hello field 3 {other:?}"),
                });
                if let Some(n) = names {
                    state.names.lock().unwrap().push(n);
                }
                let fits = names.is_none_or(|n| state.capped.load(SeqCst) && n <= 16);
                if !state.modern.load(SeqCst) && (!fits || f.finish().is_err()) {
                    let error = pack(vec![(1, text("access_denied")), (2, Value::Uint(0))]);
                    let _ = ws.send(reply(hello.id, None, "error", error)).await;
                    let _ = ws.close(None).await;
                    return;
                }
                let challenge = Challenge {
                    client,
                    nonce: [9; 32],
                    expires: now().unwrap() + 60_000,
                };
                let signer = if state.forge.load(SeqCst) {
                    key(0x77)
                } else {
                    key(1)
                };
                let mut body = vec![(1, Value::Bytes(challenge.signed(&signer)))];
                let echo = state.echo.lock().unwrap().clone();
                if !echo.is_empty() {
                    body.push((2, Value::Array(echo.into_iter().map(text).collect())));
                }
                let body = pack(body);
                ws.send(reply(hello.id, None, "challenge", body))
                    .await
                    .unwrap();
                // Admit any open: this fixture tests only the handshake.
                let Some(Ok(Message::Binary(raw))) = ws.next().await else {
                    return;
                };
                let auth = Frame::decode(&raw).unwrap();
                let bot = pack(vec![
                    (1, Value::Bytes(vec![1; 16])),
                    (2, Value::Bytes(vec![2; 16])),
                    (6, Value::Uint(1)),
                    (7, text("bot")),
                ]);
                let member = pack(vec![
                    (1, Value::Bytes(vec![1; 16])),
                    (2, text("member")),
                    (3, Value::Bytes(vec![2; 16])),
                    (4, Value::Uint(1)),
                    (5, Value::Uint(1)),
                    (6, Value::Uint(1)),
                    (7, text("standalone")),
                ]);
                let opened = if state.bot.load(SeqCst) { bot } else { member };
                ws.send(reply(auth.id, auth.group, "ok", opened))
                    .await
                    .unwrap();
                while let Some(Ok(_)) = ws.next().await {}
            });
        }
    });
    (endpoint, fixture)
}

const OLD: [u64; 2] = [1, 2];
const NEW: [u64; 3] = [1, 2, 3];

#[tokio::test]
async fn a_new_client_opens_an_old_server_and_reprobes_after_an_upgrade() {
    // Only this test shortens the re-probe interval.
    spaces_client::set_feature_probe_interval(Duration::from_millis(300));
    let keys = Keys::generate();
    let (endpoint, server) = old_server(&keys).await;
    let device = key(3);
    endpoint.open(&device, [5; 16]).await.unwrap();
    // Every name was refused, then the first sixteen, then the plain hello
    // was used.
    assert_eq!(server.hellos(), [NEW.to_vec(), NEW.to_vec(), OLD.to_vec()]);
    // A verified fallback is remembered: no second attempt right away.
    endpoint.open(&device, [5; 16]).await.unwrap();
    assert_eq!(server.hellos()[3], OLD);
    // The server is upgraded in place, same address and key. After the
    // interval the client declares the feature again and keeps it.
    server.modern.store(true, SeqCst);
    tokio::time::sleep(Duration::from_millis(400)).await;
    endpoint.open(&device, [5; 16]).await.unwrap();
    assert_eq!(server.hellos()[4], NEW);
    assert_eq!(server.hellos().len(), 5);
}

#[tokio::test]
async fn an_unverified_fallback_is_not_remembered() {
    let keys = Keys::generate();
    let (endpoint, server) = old_server(&keys).await;
    // Something that refuses field 3 but cannot sign as the server.
    server.forge.store(true, SeqCst);
    let device = key(3);
    assert!(matches!(
        endpoint.open(&device, [5; 16]).await,
        Err(Error::Trust)
    ));
    assert_eq!(server.hellos(), [NEW.to_vec(), NEW.to_vec(), OLD.to_vec()]);
    // Nothing was cached: the next session declares the feature again.
    assert!(endpoint.open(&device, [5; 16]).await.is_err());
    assert_eq!(server.hellos()[3], NEW);
}

#[tokio::test]
async fn todays_client_opens_a_server_that_takes_sixteen_names() {
    let keys = Keys::generate();
    let (endpoint, server) = old_server(&keys).await;
    server.capped.store(true, SeqCst);
    let device = key(3);
    endpoint.open(&device, [5; 16]).await.unwrap();
    // It refuses every name at once and then takes the first sixteen, which
    // leave out `parts-v1` and
    // `message-changes-v1`. The next session asks with those.
    endpoint.open(&device, [5; 16]).await.unwrap();
    let every = spaces_client::hello_names().len();
    assert_eq!(every, 18);
    assert_eq!(*server.names.lock().unwrap(), [every, 16, 16]);
}

/// A server from before changes answers as itself, but has no whole messages.
#[tokio::test]
async fn a_server_without_changes_has_to_be_updated() {
    let (endpoint, server) = old_server(&Keys::generate()).await;
    server.modern.store(true, SeqCst);
    let device = key(3);
    let mut client = endpoint.open(&device, [5; 16]).await.unwrap();
    let asked = client.posts([6; 16], &[[7; 16]]).await;
    assert_eq!(asked.err(), Some(Error::ServerUpdateRequired));
    let watching = client.watch(&[([6; 16], None)], None).await;
    assert_eq!(watching.err(), Some(Error::ServerUpdateRequired));
    // It would take a bot's answer to words that changed.
    server.bot.store(true, SeqCst);
    let bot = endpoint.open_bot(&device, [5; 16]).await;
    assert_eq!(bot.err(), Some(Error::ServerUpdateRequired));
}

/// Eighteen names: 16 unknown ones, then `read-sync`, which is echoed in
/// these tests and so shows whether the client counts it as negotiated.
const EIGHTEEN: [&str; 18] = [
    "n01",
    "n02",
    "n03",
    "n04",
    "n05",
    "n06",
    "n07",
    "n08",
    "n09",
    "n10",
    "n11",
    "n12",
    "n13",
    "n14",
    "n15",
    "n16",
    FEATURE_READ_SYNC,
    "n18",
];

/// Through the real transport with 18 names declared: the names each
/// connection's hellos carried, and whether `read-sync` was negotiated.
async fn open_with_eighteen(
    capped: bool,
    echo: &[&'static str],
    connections: usize,
) -> (Vec<usize>, Vec<bool>) {
    spaces_client::set_hello_names_on_this_thread(Some(&EIGHTEEN));
    let keys = Keys::generate();
    let (endpoint, server) = old_server(&keys).await;
    server.capped.store(capped, SeqCst);
    server.modern.store(!capped, SeqCst);
    *server.echo.lock().unwrap() = echo.to_vec();
    let device = key(3);
    let mut read_sync = Vec::new();
    for _ in 0..connections {
        let session = endpoint.open(&device, [5; 16]).await.unwrap();
        read_sync.push(session.supports_read_sync());
    }
    spaces_client::set_hello_names_on_this_thread(None);
    let names = server.names.lock().unwrap().clone();
    (names, read_sync)
}

#[tokio::test]
async fn an_old_server_gets_more_than_sixteen_names_only_once() {
    // It echoes read-sync though the client did not send it: still off.
    let (names, read_sync) = open_with_eighteen(true, &[FEATURE_READ_SYNC], 3).await;
    assert_eq!(names, [18, 16, 16, 16]);
    assert_eq!(read_sync, [false, false, false]);
}

#[tokio::test]
async fn a_new_server_gets_every_name_in_one_hello() {
    let (names, read_sync) =
        open_with_eighteen(false, &[FEATURE_HELLO_NAMES, FEATURE_READ_SYNC], 3).await;
    assert_eq!(names, [18, 18, 18]);
    assert_eq!(read_sync, [true, true, true]);
}

/// A server that took all 18, rolled back to one that takes 16 and no
/// longer echoes `hello-names-v1`: the whole list is refused once, the
/// session falls back and opens, and the next one asks with 16.
#[tokio::test]
async fn a_server_rolled_back_gets_every_name_once_more() {
    spaces_client::set_hello_names_on_this_thread(Some(&EIGHTEEN));
    let keys = Keys::generate();
    let (endpoint, server) = old_server(&keys).await;
    server.modern.store(true, SeqCst);
    *server.echo.lock().unwrap() = vec![FEATURE_HELLO_NAMES, FEATURE_READ_SYNC];
    let device = key(3);
    endpoint.open(&device, [5; 16]).await.unwrap();
    server.modern.store(false, SeqCst);
    server.capped.store(true, SeqCst);
    *server.echo.lock().unwrap() = vec![FEATURE_READ_SYNC];
    let session = endpoint.open(&device, [5; 16]).await.unwrap();
    // `read-sync` is the 17th name: not sent once the list is cut to 16.
    assert!(!session.supports_read_sync());
    drop(session);
    endpoint.open(&device, [5; 16]).await.unwrap();
    spaces_client::set_hello_names_on_this_thread(None);
    // 18; then 18 refused and 16; then 16 alone.
    assert_eq!(*server.names.lock().unwrap(), [18, 18, 16, 16]);
}

/// What is remembered is kept per address and signing key: another key at
/// the same address is asked with every name again.
#[tokio::test]
async fn another_key_at_the_same_address_is_not_taken_for_the_old_server() {
    spaces_client::set_hello_names_on_this_thread(Some(&EIGHTEEN));
    let keys = Keys::generate();
    let (endpoint, server) = old_server(&keys).await;
    server.capped.store(true, SeqCst);
    let device = key(3);
    endpoint.open(&device, [5; 16]).await.unwrap();
    // The fixture signs as key 1: this endpoint's check fails.
    let mut other = endpoint.clone();
    other.server = key(2).public_key();
    assert!(other.open(&device, [5; 16]).await.is_err());
    spaces_client::set_hello_names_on_this_thread(None);
    assert_eq!(*server.names.lock().unwrap(), [18, 16, 18, 16]);
}

/// One that echoes `hello-names-v1` and refuses more than 16, as if rolled
/// back between two hellos: the session has 16 names, and as it says it takes
/// all, the next one asks with all again.
#[tokio::test]
async fn a_server_that_says_it_takes_every_name_is_asked_with_them_again() {
    let (names, read_sync) =
        open_with_eighteen(true, &[FEATURE_HELLO_NAMES, FEATURE_READ_SYNC], 2).await;
    assert_eq!(names, [18, 16, 18, 16]);
    assert_eq!(read_sync, [false, false]);
}
