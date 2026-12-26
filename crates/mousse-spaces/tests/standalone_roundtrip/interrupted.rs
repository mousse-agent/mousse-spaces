//! A connection cut during the TLS handshake proves nothing about the server:
//! it is a lost connection. An answer that fails verification is a refusal.
use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

/// The header of a handshake record whose body never comes.
const HALF_RECORD: &[u8] = &[0x16, 3, 3, 0, 0x7a, 2];
/// A fatal `handshake_failure` alert.
const ALERT: &[u8] = &[0x15, 3, 3, 0, 2, 2, 40];

/// Accept one connection, read the whole ClientHello, answer with `reply` and
/// drop the connection, with a TCP reset when `reset`.
async fn cut(listener: &TcpListener, reply: &[u8], reset: bool) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut header = [0; 5];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 0x16, "a TLS handshake record");
    let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
    stream.read_exact(&mut hello).await.unwrap();
    stream.write_all(reply).await.unwrap();
    if reset {
        socket2::SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    }
}

#[tokio::test]
async fn an_interrupted_handshake_is_a_lost_connection_and_the_next_one_works() {
    let root = tempfile::tempdir().unwrap();
    let group = Service::open(root.path())
        .unwrap()
        .create(&key(3), [1; 16], "Atlas", "Mina")
        .unwrap()
        .group;
    let keys = Keys::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = Endpoint::pinned(
        addr,
        keys.ca.clone(),
        pin(&keys.cert).unwrap(),
        key(1).public_key(),
    );
    let mut wrong = Vec::new();
    for (case, reply, reset, expected) in [
        ("closed", &b""[..], false, Error::Transport),
        ("reset", b"", true, Error::Transport),
        ("closed mid-record", HALF_RECORD, false, Error::Transport),
        // The peer answered, and what it said is not this server.
        ("alert", ALERT, false, Error::Trust),
        (
            "not TLS",
            b"HTTP/1.1 400 Bad Request\r\n\r\n",
            false,
            Error::Trust,
        ),
    ] {
        let owner = key(3);
        let (opened, ()) = tokio::join!(endpoint.open(&owner, group), cut(&listener, reply, reset));
        let got = opened.err();
        if got != Some(expected) {
            wrong.push(format!("{case}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    drop(listener);

    // The same endpoint reaches the real server at that address.
    let running = keys.start_at(addr, root.path()).await;
    endpoint.open(&key(3), group).await.unwrap();
    running.shutdown().await;
    // Another certificate authority there is still refused.
    let running = Keys::generate().start_at(addr, root.path()).await;
    assert_eq!(
        endpoint.open(&key(3), group).await.err(),
        Some(Error::Trust)
    );
    running.shutdown().await;
}
