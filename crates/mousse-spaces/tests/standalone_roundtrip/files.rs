//! Files in channel messages (`files-v1`) over a real socket: upload in
//! parts, resume on a new connection, send with files, retry a lost reply,
//! read back, and what an older client gets.
use super::*;
use sha2::{Digest, Sha256};
use spaces_core::wire::{
    files::{fallback_text, File, CHUNK},
    messages::{At, LIST},
};

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[tokio::test]
async fn files_upload_resume_send_retry_and_read_over_the_socket() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    store
        .session(g.group, &mina)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                admin: false,
                key: jo.public_key(),
            },
        )
        .unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let bytes: Vec<u8> = (0..CHUNK + 1000).map(|i| (i % 253) as u8).collect();

    // The first part on one connection, the rest on a new one after resume.
    let mut first = e.open(&jo, g.group).await.unwrap();
    assert!(first.supports_files());
    let up = first
        .file_begin(
            g.general,
            "plan.pdf",
            "application/pdf",
            bytes.len() as u64,
            sha(&bytes),
        )
        .await
        .unwrap();
    assert_eq!(up.offset, 0);
    first.file_part(up.id, 0, &bytes[..CHUNK]).await.unwrap();
    drop(first);
    let mut jo_client = e.open(&jo, g.group).await.unwrap();
    let resumed = jo_client
        .file_begin(
            g.general,
            "plan.pdf",
            "application/pdf",
            bytes.len() as u64,
            sha(&bytes),
        )
        .await
        .unwrap();
    assert_eq!((resumed.id, resumed.offset), (up.id, CHUNK as u64));
    let done = jo_client
        .file_part(up.id, CHUNK as u64, &bytes[CHUNK..])
        .await
        .unwrap();
    assert!(done.complete);

    // Send with files; the reply is "lost" and the same draft is sent again.
    let draft = jo_client.prepare(g.general, &fallback_text(1)).unwrap();
    let entry = File {
        name: "plan.pdf".into(),
        r#type: "application/pdf".into(),
        size: bytes.len() as u64,
        sha256: sha(&bytes),
    };
    // Any number of files, until the record would outgrow one frame.
    assert!(jo_client
        .sign_files(&draft, vec![entry.clone(); 64], true)
        .is_ok());
    assert_eq!(
        jo_client.sign_files(&draft, vec![entry.clone(); 5000], true),
        Err(Error::Limit)
    );
    let record = jo_client.sign_files(&draft, vec![entry], true).unwrap();
    let ack = jo_client
        .transmit_files(&draft, &record, &[up.id])
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut retry = e.open(&jo, g.group).await.unwrap();
    assert_eq!(
        retry
            .transmit_files(&draft, &record, &[up.id])
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap(),
        ack
    );

    // Mina reads the page with the record and the file in two reads.
    let mut reader = e.open(&mina, g.group).await.unwrap();
    let page = reader.list(&newest(g.general)).await.unwrap();
    assert_eq!(page.posts.len(), 1);
    let files = page.posts[0].said.as_ref().unwrap().files.as_ref().unwrap();
    assert!(files.fallback && files.files[0].name == "plan.pdf");
    let a = reader.file_read(g.general, ack.id, 0, 0).await.unwrap();
    let b = reader
        .file_read(g.general, ack.id, 0, a.data.len() as u64)
        .await
        .unwrap();
    assert!(a.more && !b.more);
    assert_eq!([a.data, b.data].concat(), bytes);
    assert!(matches!(
        reader.file_read(g.general, ack.id, 1, 0).await,
        Err(Error::Request)
    ));
    server.shutdown().await;
}

/// What a correct client never sends, on the raw request path: a file record
/// past the format bound.
#[tokio::test]
async fn the_server_refuses_an_oversized_file_record() {
    use spaces_core::wire::{files::RECORD, pack, Value::*};
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    // The message bytes are never reached: the check comes first.
    let send = |record: Vec<u8>| {
        pack(vec![
            (1, Bytes(vec![0])),
            (3, Bytes(record)),
            (4, Array(vec![Bytes(vec![7; 16])])),
        ])
    };
    let mut client = e.open(&mina, g.group).await.unwrap();
    assert!(client.supports_files());
    assert_eq!(
        client
            .raw_exchange_for_tests("send", send(vec![0; RECORD + 1]))
            .await
            .err(),
        Some(Error::Limit)
    );
    server.shutdown().await;
}

/// Over the socket, the frame bound by peer and kind: a legacy peer's frame
/// over `MESSAGE + 2048` ends its session as before, whatever its kind; with
/// `files-v1` a whole chunk is read, and any other kind over that bound still
/// ends the session. Just under the bound, a send is read and answered.
/// (Other request kinds were already limited to `CONTROL` by
/// `Frame::decode`, below this bound.)
#[tokio::test]
async fn only_a_files_session_sends_a_chunk_past_the_old_frame_bound() {
    use spaces_core::wire::{pack, Value::*, MESSAGE};
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let padded = |n: usize| pack(vec![(1, Bytes(vec![0; n]))]);
    let over = MESSAGE + 4096;

    // A refusal or a close ends its session, so each case opens its own.
    for kind in [LIST, "file.begin", "file.read", "command.part", "react"] {
        let mut client = e.open(&mina, g.group).await.unwrap();
        assert!(client.supports_files());
        assert_eq!(
            client
                .raw_exchange_for_tests(kind, padded(over))
                .await
                .err(),
            Some(Error::Transport),
            "files {kind}"
        );
    }

    // The same session takes a whole chunk and goes on.
    let bytes = vec![5u8; CHUNK];
    let mut client = e.open(&mina, g.group).await.unwrap();
    let up = client
        .file_begin(
            g.general,
            "a.bin",
            "application/octet-stream",
            CHUNK as u64,
            sha(&bytes),
        )
        .await
        .unwrap();
    let body = pack(vec![
        (1, Bytes(up.id.to_vec())),
        (2, Uint(0)),
        (3, Bytes(bytes.clone())),
    ]);
    assert!(body.len() > MESSAGE + 2048);
    client
        .raw_exchange_for_tests("file.part", body)
        .await
        .unwrap();
    let done = client
        .file_begin(
            g.general,
            "a.bin",
            "application/octet-stream",
            CHUNK as u64,
            sha(&bytes),
        )
        .await
        .unwrap();
    assert_eq!(
        (done.id, done.offset, done.complete),
        (up.id, CHUNK as u64, true)
    );
    server.shutdown().await;
}

/// An oversized frame ends only its own connection: a fresh one from the
/// same device then begins, sends parts, sends with files and reads messages.
#[tokio::test]
async fn after_an_oversized_frame_a_fresh_connection_works() {
    use spaces_core::wire::{pack, Value::*, MESSAGE};
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut closed = e.open(&mina, g.group).await.unwrap();
    let over = pack(vec![(1, Bytes(vec![0; MESSAGE + 4096]))]);
    assert_eq!(
        closed.raw_exchange_for_tests(LIST, over).await.err(),
        Some(Error::Transport)
    );

    let mut client = e.open(&mina, g.group).await.unwrap();
    let bytes = b"after the close".to_vec();
    let up = client
        .file_begin(
            g.general,
            "a.txt",
            "text/plain",
            bytes.len() as u64,
            sha(&bytes),
        )
        .await
        .unwrap();
    assert!(client.file_part(up.id, 0, &bytes).await.unwrap().complete);
    let draft = client.prepare(g.general, "with a file").unwrap();
    let entry = File {
        name: "a.txt".into(),
        r#type: "text/plain".into(),
        size: bytes.len() as u64,
        sha256: sha(&bytes),
    };
    let record = client.sign_files(&draft, vec![entry], false).unwrap();
    let ack = client
        .transmit_files(&draft, &record, &[up.id])
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let page = client.list(&newest(g.general)).await.unwrap();
    assert_eq!(page.posts.len(), 1);
    assert_eq!(page.posts[0].id(), ack.id);
    let files = &page.posts[0].said.as_ref().unwrap().files;
    assert_eq!(files.as_ref().unwrap().files[0].name, "a.txt");
    server.shutdown().await;
}

/// Pages trimmed to one frame for a `files-v1` connection skip nothing: the
/// client follows the cursor through the shorter pages, and a message whose
/// file record alone nearly fills a frame comes back on a page of its own.
#[tokio::test]
async fn trimmed_pages_skip_nothing_and_a_full_record_gets_its_own_page() {
    use spaces_core::wire::files::{MAX_NAME, MAX_TYPE};
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mut client = e.open(&mina, g.group).await.unwrap();
    let bytes = b"one small file".to_vec();
    let entry = File {
        name: "n".repeat(MAX_NAME),
        r#type: format!("a/{}", "b".repeat(MAX_TYPE - 2)),
        size: bytes.len() as u64,
        sha256: sha(&bytes),
    };
    // Sequences 11, 13 and 14 carry the fullest record that fits; the rest
    // are plain messages.
    let mut big = Vec::new();
    for seq in 1..=14u64 {
        let draft = client.prepare(g.general, &format!("m{seq}")).unwrap();
        if [11, 13, 14].contains(&seq) {
            // Its own upload: one attached to a message stands for no other.
            let up = client
                .file_begin(g.general, "s.bin", "a/b", bytes.len() as u64, sha(&bytes))
                .await
                .unwrap();
            client.file_part(up.id, 0, &bytes).await.unwrap();
            // The most entries (one upload named for each) that still sign.
            let (mut lo, mut hi) = (1usize, 2000usize);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                match client.sign_files(&draft, vec![entry.clone(); mid], false) {
                    Ok(_) => lo = mid,
                    Err(Error::Limit) => hi = mid,
                    Err(other) => panic!("{other:?}"),
                }
            }
            let record = client
                .sign_files(&draft, vec![entry.clone(); lo], false)
                .unwrap();
            assert!(record.len() > 150 * 1024, "{}", record.len());
            client
                .transmit_files(&draft, &record, &vec![up.id; lo])
                .await
                .unwrap()
                .acknowledge()
                .await
                .unwrap();
            big.push(seq);
        } else {
            client
                .transmit(&draft)
                .await
                .unwrap()
                .acknowledge()
                .await
                .unwrap();
        }
    }
    let mut seen = Vec::new();
    let mut pages = Vec::new();
    let mut ask = newest(g.general);
    loop {
        let page = client.list(&ask).await.unwrap();
        assert_eq!(page.head, 14);
        assert!(!page.posts.is_empty());
        pages.push(page.posts.iter().map(|p| p.seq).collect::<Vec<_>>());
        for post in page.posts.iter().rev() {
            let files = &post.said.as_ref().unwrap().files;
            assert_eq!(files.is_some(), big.contains(&post.seq), "{}", post.seq);
            seen.push(post.seq);
        }
        if !page.older {
            break;
        }
        ask.at = At::Before(page.from);
    }
    // Every message once, newest first, with no gap.
    assert_eq!(seen, (1..=14).rev().collect::<Vec<_>>());
    // Two full records never share a page: 14 comes back alone, and a page
    // that holds fewer than were asked for was followed on.
    assert_eq!(pages[0], [14]);
    assert!(pages.len() >= 3, "{pages:?}");
    server.shutdown().await;
}
