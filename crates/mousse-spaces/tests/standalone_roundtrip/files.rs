//! Files in channel messages (`files-v1`) over a real socket: upload in
//! parts, resume on a new connection, send with files, retry a lost reply,
//! read back, and what an older client gets.
use super::*;
use sha2::{Digest, Sha256};
use spaces_core::wire::files::{fallback_text, File, CHUNK};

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
    let page = reader.history(g.general, None).await.unwrap();
    assert_eq!(page.rows.len(), 1);
    let files = page.rows[0].files.as_ref().unwrap();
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

    // An older client: no record on its rows (it shows the fallback text),
    // and file calls answer update_required without reaching the server.
    let mut old = e.clone();
    old.declare_features = false;
    let mut legacy = old.open(&mina, g.group).await.unwrap();
    assert!(!legacy.supports_files());
    let page = legacy.history(g.general, None).await.unwrap();
    assert!(page.rows[0].files.is_none());
    assert_eq!(page.rows[0].message.text, fallback_text(1));
    assert_eq!(
        legacy.file_read(g.general, ack.id, 0, 0).await,
        Err(Error::UpdateRequired)
    );
    server.shutdown().await;
}
