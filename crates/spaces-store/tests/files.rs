//! Files in Group channel messages (`files-v1`, D3/D4, no usage caps): upload, resume,
//! attach on send, read, retry, access and expiry.
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        files::{fallback_text, File, MessageFiles, CHUNK},
        messages::List,
        Hash, Message, FRAME,
    },
    Command,
    Error::*,
    Id, Selection,
};
use spaces_store::{Error, Error::Policy, Service, Session, SoftwareKey, UPLOAD_TTL};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn sha(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// 300 KiB: three parts, the last one short.
fn photo() -> Vec<u8> {
    (0..300 * 1024).map(|i| (i % 251) as u8).collect()
}

struct Group {
    group: Id,
    general: Id,
    owner: Id,
    jo: Id,
}

fn setup(store: &mut Service) -> Group {
    let g = store.create(&key(1), [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let jo = owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: key(2).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    Group {
        group: g.group,
        general: g.general,
        owner: g.owner,
        jo,
    }
}

fn message(g: &Group, channel: Id, id: u8, text: &str, created: u64) -> Vec<u8> {
    Message {
        group: g.group,
        channel,
        id: [id; 16],
        member: g.jo,
        author: key(2).public_key(),
        created,
        text: text.into(),
    }
    .signed(&key(2))
    .unwrap()
}

fn record(signed: &[u8], files: &[(&str, &[u8])], fallback: bool) -> Vec<u8> {
    let files = files
        .iter()
        .map(|(name, bytes)| File {
            name: (*name).into(),
            r#type: "image/jpeg".into(),
            size: bytes.len() as u64,
            sha256: sha(bytes),
        })
        .collect();
    MessageFiles::for_message(signed, files, fallback)
        .unwrap()
        .signed_with(&key(2))
        .unwrap()
}

/// Upload `bytes` whole, in full chunks.
fn upload(s: &Session, channel: Id, name: &str, bytes: &[u8], now: u64) -> Id {
    let up = s
        .file_begin(
            channel,
            name,
            "image/jpeg",
            bytes.len() as u64,
            sha(bytes),
            now,
        )
        .unwrap();
    let mut at = up.offset as usize;
    while at < bytes.len() {
        let end = (at + CHUNK).min(bytes.len());
        let next = s.file_part(up.id, at as u64, &bytes[at..end], now).unwrap();
        assert_eq!(next.offset as usize, end);
        assert_eq!(next.complete, end == bytes.len());
        at = end;
    }
    up.id
}

fn read_all(s: &Session, channel: Id, message: Id, index: u64, now: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let part = s
            .file_read(channel, message, index, out.len() as u64, now)
            .unwrap();
        assert!(part.data.len() <= CHUNK);
        out.extend_from_slice(&part.data);
        if !part.more {
            assert_eq!(part.sha256, sha(&out));
            assert_eq!(part.size as usize, out.len());
            return out;
        }
    }
}

#[test]
fn files_upload_attach_on_send_and_read_back_for_every_channel_reader() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let t = now();
    let (a, b) = (photo(), b"hello".to_vec());
    let ua = upload(&jo, g.general, "photo.jpg", &a, t);
    let ub = upload(&jo, g.general, "note.txt", &b, t);
    let signed = message(&g, g.general, 3, &fallback_text(2), t);
    let files = record(&signed, &[("photo.jpg", &a), ("note.txt", &b)], true);
    let ack = jo.send_files(&signed, None, &files, &[ua, ub], t).unwrap();
    assert_eq!(ack.seq, 1);
    // The owner reads both files; the index past the end is a bad request.
    assert_eq!(read_all(&owner, g.general, [3; 16], 0, t), a);
    assert_eq!(read_all(&owner, g.general, [3; 16], 1, t), b);
    assert!(matches!(
        owner.file_read(g.general, [3; 16], 2, 0, t),
        Err(Error::Request)
    ));
    // A read can start mid-chunk and past the end is refused.
    let mid = owner.file_read(g.general, [3; 16], 0, 1000, t).unwrap();
    assert_eq!(mid.data[..], a[1000..CHUNK]);
    assert!(matches!(
        owner.file_read(g.general, [3; 16], 0, a.len() as u64 + 1, t),
        Err(Error::Request)
    ));
    // A channel the reader is not in is denied before any lookup.
    assert!(matches!(
        owner.file_read([9; 16], [3; 16], 0, 0, t),
        Err(Policy(Denied))
    ));
    // Attached uploads can be neither resumed nor written to again.
    assert!(matches!(
        jo.file_part(ua, 0, &a[..CHUNK], t),
        Err(Error::Request)
    ));
    let fresh = jo
        .file_begin(
            g.general,
            "photo.jpg",
            "image/jpeg",
            a.len() as u64,
            sha(&a),
            t,
        )
        .unwrap();
    assert!(fresh.id != ua && fresh.offset == 0);
}

#[test]
fn an_upload_resumes_after_restart_from_its_stored_offset() {
    let root = tempfile::tempdir().unwrap();
    let a = photo();
    let t = now();
    let (g, id) = {
        let mut store = Service::open(root.path()).unwrap();
        let g = setup(&mut store);
        let jo = store.session(g.group, &key(2)).unwrap();
        let up = jo
            .file_begin(
                g.general,
                "photo.jpg",
                "image/jpeg",
                a.len() as u64,
                sha(&a),
                t,
            )
            .unwrap();
        assert_eq!((up.offset, up.complete), (0, false));
        jo.file_part(up.id, 0, &a[..CHUNK], t).unwrap();
        (g, up.id)
    };
    let store = Service::open(root.path()).unwrap();
    let jo = store.session(g.group, &key(2)).unwrap();
    // The same member, channel, hash, size, name and type: the same upload
    // and offset. Another name or type is another upload.
    let up = jo
        .file_begin(
            g.general,
            "photo.jpg",
            "image/jpeg",
            a.len() as u64,
            sha(&a),
            t + 1,
        )
        .unwrap();
    assert_eq!((up.id, up.offset), (id, CHUNK as u64));
    for (name, r#type) in [("renamed.jpg", "image/jpeg"), ("photo.jpg", "image/png")] {
        let other = jo
            .file_begin(g.general, name, r#type, a.len() as u64, sha(&a), t + 1)
            .unwrap();
        assert!(other.id != id && other.offset == 0);
    }
    // A part sent again after a lost reply stores nothing and answers the
    // current offset; a different part at an old offset, or a gap, is refused.
    assert_eq!(
        jo.file_part(id, 0, &a[..CHUNK], t).unwrap().offset,
        CHUNK as u64
    );
    assert!(matches!(
        jo.file_part(id, 0, &a[1..CHUNK + 1], t),
        Err(Error::Request)
    ));
    assert!(matches!(
        jo.file_part(id, 2 * CHUNK as u64, &a[2 * CHUNK..], t),
        Err(Error::Request)
    ));
    // Past the declared size, or too large a part: refused.
    assert!(matches!(
        jo.file_part(id, CHUNK as u64, &vec![0; CHUNK + 1], t),
        Err(Error::Request)
    ));
    // Another member cannot resume or write to it.
    let owner = store.session(g.group, &key(1)).unwrap();
    assert!(matches!(
        owner.file_part(id, CHUNK as u64, &a[CHUNK..2 * CHUNK], t),
        Err(Policy(Denied))
    ));
    let theirs = owner
        .file_begin(
            g.general,
            "photo.jpg",
            "image/jpeg",
            a.len() as u64,
            sha(&a),
            t,
        )
        .unwrap();
    assert!(theirs.id != id && theirs.offset == 0);
    assert_eq!(upload(&jo, g.general, "photo.jpg", &a, t), id);
}

#[test]
fn a_hash_mismatch_or_incomplete_upload_commits_nothing() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    let a = photo();
    // The last part completes the bytes but their hash is not the declared
    // one: refused, and the upload is gone so a new begin starts over.
    let mut wrong = a.clone();
    *wrong.last_mut().unwrap() ^= 1;
    let up = jo
        .file_begin(g.general, "p.jpg", "image/jpeg", a.len() as u64, sha(&a), t)
        .unwrap();
    jo.file_part(up.id, 0, &wrong[..CHUNK], t).unwrap();
    jo.file_part(up.id, CHUNK as u64, &wrong[CHUNK..2 * CHUNK], t)
        .unwrap();
    assert!(matches!(
        jo.file_part(up.id, 2 * CHUNK as u64, &wrong[2 * CHUNK..], t),
        Err(Error::Request)
    ));
    assert!(matches!(
        jo.file_part(up.id, 2 * CHUNK as u64, &a[2 * CHUNK..], t),
        Err(Error::Gone)
    ));
    let again = jo
        .file_begin(g.general, "p.jpg", "image/jpeg", a.len() as u64, sha(&a), t)
        .unwrap();
    assert!(again.id != up.id && again.offset == 0);

    // A send naming an incomplete upload: nothing commits, not even the text.
    jo.file_part(again.id, 0, &a[..CHUNK], t).unwrap();
    let signed = message(&g, g.general, 3, "look", t);
    let files = record(&signed, &[("p.jpg", &a)], false);
    assert!(matches!(
        jo.send_files(&signed, None, &files, &[again.id], t),
        Err(Error::Request)
    ));
    assert_eq!(
        jo.listing(&List::newest(g.general, 12), FRAME, now())
            .unwrap()
            .messages
            .len(),
        0
    );
    assert_eq!(jo.sent([3; 16]).unwrap(), None);
    // A record whose entry does not match the upload (another file's hash,
    // the wrong count or a repeated upload): refused the same way.
    let b = b"other".to_vec();
    let ub = upload(&jo, g.general, "b.txt", &b, t);
    let mismatched = record(&signed, &[("p.jpg", &a)], false);
    assert!(matches!(
        jo.send_files(&signed, None, &mismatched, &[ub], t),
        Err(Error::Request)
    ));
    // A repeated upload must match every entry it stands for.
    let two = record(&signed, &[("b.txt", &b), ("p.jpg", &a)], false);
    assert!(matches!(
        jo.send_files(&signed, None, &two, &[ub, ub], t),
        Err(Error::Request)
    ));
    assert!(matches!(
        jo.send_files(&signed, None, &two, &[ub], t),
        Err(Error::Request)
    ));
    assert_eq!(
        jo.listing(&List::newest(g.general, 12), FRAME, now())
            .unwrap()
            .messages
            .len(),
        0
    );
    // Once complete, the same message commits, once.
    let ua = upload(&jo, g.general, "p.jpg", &a, t);
    assert_eq!(ua, again.id);
    assert_eq!(
        jo.send_files(&signed, None, &files, &[ua], t).unwrap().seq,
        1
    );
}

#[test]
fn a_retried_send_answers_the_first_receipt_and_another_record_conflicts() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    let a = photo();
    let ua = upload(&jo, g.general, "p.jpg", &a, t);
    let signed = message(&g, g.general, 3, &fallback_text(1), t);
    let files = record(&signed, &[("p.jpg", &a)], true);
    let first = jo.send_files(&signed, None, &files, &[ua], t).unwrap();
    // The reply was lost: the same message and files answer the same receipt.
    assert_eq!(
        jo.send_files(&signed, None, &files, &[ua], t + 5).unwrap(),
        first
    );
    assert_eq!(
        jo.listing(&List::newest(g.general, 12), FRAME, now())
            .unwrap()
            .messages
            .len(),
        1
    );
    // The same message with other files, or with none: id_conflict.
    let other = record(&signed, &[("q.jpg", &a)], true);
    assert!(matches!(
        jo.send_files(&signed, None, &other, &[ua], t),
        Err(Policy(Conflict))
    ));
    assert!(matches!(jo.send(&signed, t), Err(Policy(Conflict))));
    // A message first sent without files cannot gain them on a retry.
    let plain = message(&g, g.general, 4, "plain", t);
    jo.send(&plain, t).unwrap();
    let ub = upload(&jo, g.general, "p.jpg", &a, t);
    let late = record(&plain, &[("p.jpg", &a)], false);
    assert!(matches!(
        jo.send_files(&plain, None, &late, &[ub], t),
        Err(Policy(Conflict))
    ));
}

#[test]
fn losing_channel_access_stops_uploads_and_reads() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let owner = store.session(g.group, &key(1)).unwrap();
    let jo = store.session(g.group, &key(2)).unwrap();
    let design = owner
        .apply(
            [5; 16],
            2,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, g.jo],
                bots: vec![],
            }),
        )
        .unwrap()
        .id;
    let t = now();
    let a = photo();
    let ua = upload(&jo, design, "p.jpg", &a, t);
    let signed = message(&g, design, 3, "look", t);
    jo.send_files(
        &signed,
        None,
        &record(&signed, &[("p.jpg", &a)], false),
        &[ua],
        t,
    )
    .unwrap();
    let pending = jo
        .file_begin(
            design,
            "q.jpg",
            "image/jpeg",
            a.len() as u64,
            sha(&b"q"[..]),
            t,
        )
        .unwrap();
    // Jo reads the first chunk, then is taken out of the channel.
    assert!(jo.file_read(design, [3; 16], 0, 0, t).unwrap().more);
    let revision = owner.view().unwrap().revision;
    owner
        .apply(
            [6; 16],
            revision,
            Command::Update(
                design,
                Selection {
                    name: "Design".into(),
                    members: vec![g.owner],
                    bots: vec![],
                },
            ),
        )
        .unwrap();
    // The next read and the next part are refused; no new upload starts.
    assert!(matches!(
        jo.file_read(design, [3; 16], 0, CHUNK as u64, t),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        jo.file_part(pending.id, 0, &a[..CHUNK], t),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        jo.file_begin(design, "r.jpg", "image/jpeg", 1, sha(b"r"), t),
        Err(Policy(Denied))
    ));
    // The owner still reads it.
    assert_eq!(read_all(&owner, design, [3; 16], 0, t), a);
}

#[test]
fn idle_uploads_and_expired_messages_take_their_files_with_them() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let owner = store.session(g.group, &key(1)).unwrap();
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    let a = photo();
    let baseline = store.usage(g.group).unwrap().logical_bytes;

    // An upload with no progress for a day goes; a part then finds it gone.
    let idle = jo
        .file_begin(g.general, "p.jpg", "image/jpeg", a.len() as u64, sha(&a), t)
        .unwrap();
    jo.file_part(idle.id, 0, &a[..CHUNK], t).unwrap();
    assert!(store.usage(g.group).unwrap().logical_bytes >= baseline + CHUNK as u64);
    let later = t + UPLOAD_TTL + 1;
    assert!(matches!(
        jo.file_part(idle.id, CHUNK as u64, &a[CHUNK..2 * CHUNK], later),
        Err(Error::Gone)
    ));
    assert!(store.usage(g.group).unwrap().logical_bytes < baseline + CHUNK as u64);

    // A message sent three days ago, then a one-day retention: its files go.
    let old = t - 3 * 86_400_000;
    let ua = upload(&jo, g.general, "p.jpg", &a, old);
    let signed = message(&g, g.general, 3, "old", old);
    jo.send_files(
        &signed,
        None,
        &record(&signed, &[("p.jpg", &a)], false),
        &[ua],
        old,
    )
    .unwrap();
    assert!(store.usage(g.group).unwrap().logical_bytes > baseline + a.len() as u64);
    let revision = owner.view().unwrap().revision;
    owner
        .apply([7; 16], revision, Command::SetRetention { days: 1, now: t })
        .unwrap();
    assert!(matches!(
        owner.file_read(g.general, [3; 16], 0, 0, t),
        Err(Error::Gone)
    ));
    assert!(store.usage(g.group).unwrap().logical_bytes < baseline + a.len() as u64);
}

/// The daily cleanup takes only idle unattached uploads. An attached file is
/// kept at any age, an upload resumed within the day stays, and a retry
/// whose files are begun again after the cleanup answers its first receipt,
/// or commits once when the first attempt never arrived.
#[test]
fn the_daily_cleanup_takes_only_idle_unattached_uploads() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let t0 = now();
    let a = photo();
    let begin = |name: &str, at: u64| {
        jo.file_begin(g.general, name, "image/jpeg", a.len() as u64, sha(&a), at)
            .unwrap()
    };

    // Attached: sent with a message.
    let sent = upload(&jo, g.general, "s.jpg", &a, t0);
    let signed = message(&g, g.general, 3, "sent", t0);
    let files = record(&signed, &[("s.jpg", &a)], false);
    let first = jo.send_files(&signed, None, &files, &[sent], t0).unwrap();
    // Resumed just inside the day, idle since the start, and complete but
    // never sent (its send was lost before the server got it).
    let resumed = begin("r.jpg", t0);
    jo.file_part(resumed.id, 0, &a[..CHUNK], t0).unwrap();
    let idle = begin("i.jpg", t0);
    jo.file_part(idle.id, 0, &a[..CHUNK], t0).unwrap();
    let unsent = upload(&jo, g.general, "p.jpg", &a, t0);
    let again = begin("r.jpg", t0 + UPLOAD_TTL - 1);
    assert_eq!((again.id, again.offset), (resumed.id, CHUNK as u64));

    // Past the day, the next file request runs the cleanup.
    let later = t0 + UPLOAD_TTL + 1;
    let next = jo
        .file_part(resumed.id, CHUNK as u64, &a[CHUNK..2 * CHUNK], later)
        .unwrap();
    assert_eq!(next.offset, 2 * CHUNK as u64);
    assert!(matches!(
        jo.file_part(idle.id, CHUNK as u64, &a[CHUNK..2 * CHUNK], later),
        Err(Error::Gone)
    ));
    for (name, gone) in [("i.jpg", idle.id), ("p.jpg", unsent)] {
        let fresh = begin(name, later);
        assert!(fresh.id != gone && fresh.offset == 0, "{name}");
    }

    // The attached file, a month on and after another cleanup.
    let month = t0 + 30 * UPLOAD_TTL;
    begin("x.jpg", month);
    assert_eq!(read_all(&jo, g.general, [3; 16], 0, month), a);

    // A retry of the sent message with its file begun again: the first
    // receipt, and the new upload is left unattached.
    let redo = upload(&jo, g.general, "s.jpg", &a, month);
    assert_ne!(redo, sent);
    let ack = jo
        .send_files(&signed, None, &files, &[redo], month)
        .unwrap();
    assert_eq!(
        (ack.id, ack.seq, ack.committed),
        (first.id, first.seq, first.committed)
    );
    assert_eq!(begin("s.jpg", month).id, redo);

    // The lost send, its upload reclaimed: begun again, it commits once.
    let lost = message(&g, g.general, 4, "lost", t0);
    let files = record(&lost, &[("p.jpg", &a)], false);
    let up = upload(&jo, g.general, "p.jpg", &a, month);
    let once = jo.send_files(&lost, None, &files, &[up], month).unwrap();
    assert_eq!(once.seq, first.seq + 1);
    let up = upload(&jo, g.general, "p.jpg", &a, month);
    let twice = jo.send_files(&lost, None, &files, &[up], month).unwrap();
    assert_eq!((twice.seq, twice.committed), (once.seq, once.committed));
}

#[test]
fn names_types_and_empty_files_are_checked_before_anything_is_stored() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    for name in ["C:\\Users\\jo\\p.jpg", "/home/jo/p.jpg", "", "..", "a\nb"] {
        assert!(matches!(
            jo.file_begin(g.general, name, "image/jpeg", 1, sha(b"x"), t),
            Err(Error::Request)
        ));
    }
    assert!(matches!(
        jo.file_begin(g.general, "p.jpg", "jpeg", 1, sha(b"x"), t),
        Err(Error::Request)
    ));
    // An empty file is complete at once, when its hash is the empty hash.
    let empty = jo
        .file_begin(g.general, "e.txt", "text/plain", 0, sha(b""), t)
        .unwrap();
    assert!(empty.complete && empty.offset == 0);
    assert!(matches!(
        jo.file_begin(g.general, "e.txt", "text/plain", 0, sha(b"x"), t),
        Err(Error::Request)
    ));
}

#[test]
fn no_quota_refuses_file_bytes_and_usage_still_counts_them() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    // A policy far below what the Group holds, and read-only: reporting only.
    let policy = spaces_store::GroupLimits {
        version: 1,
        max_people: 10,
        max_bytes: 1,
        read_only: true,
    };
    store.set_limits(g.group, policy).unwrap();
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    let before = store.usage(g.group).unwrap().logical_bytes;
    let a = photo();
    upload(&jo, g.general, "p.jpg", &a, t);
    assert!(store.usage(g.group).unwrap().logical_bytes >= before + a.len() as u64);
}

#[test]
fn a_retry_with_new_upload_ids_answers_the_first_receipt_and_only_the_record_counts() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    let (a, b) = (photo(), b"second".to_vec());
    let ua = upload(&jo, g.general, "a.jpg", &a, t);
    let ub = upload(&jo, g.general, "b.txt", &b, t);
    let signed = message(&g, g.general, 3, "two", t);
    let files = record(&signed, &[("a.jpg", &a), ("b.txt", &b)], false);
    let first = jo.send_files(&signed, None, &files, &[ua, ub], t).unwrap();
    // After a restart the sender uploads the same bytes again under new IDs,
    // and signs the same record again: the first receipt, before any upload
    // is looked at. IDs the server never saw are not looked at either.
    let ua2 = upload(&jo, g.general, "a.jpg", &a, t);
    assert_ne!(ua2, ua);
    let resigned = record(&signed, &[("a.jpg", &a), ("b.txt", &b)], false);
    assert_eq!(
        jo.send_files(&signed, None, &resigned, &[ua2, [0xee; 16]], t + 1)
            .unwrap(),
        first
    );
    assert_eq!(
        jo.listing(&List::newest(g.general, 12), FRAME, now())
            .unwrap()
            .messages
            .len(),
        1
    );
    // The new upload stays unattached and resumable.
    let again = jo
        .file_begin(g.general, "a.jpg", "image/jpeg", a.len() as u64, sha(&a), t)
        .unwrap();
    assert!(again.id == ua2 && again.complete);
    // Another order, name or fallback flag is another record: id_conflict.
    for other in [
        record(&signed, &[("b.txt", &b), ("a.jpg", &a)], false),
        record(&signed, &[("a.jpg", &a), ("c.txt", &b)], false),
    ] {
        assert!(matches!(
            jo.send_files(&signed, None, &other, &[ua2, ub], t),
            Err(Policy(Conflict))
        ));
    }
}

#[test]
fn an_empty_file_is_complete_at_begin_and_sends_and_reads_with_no_part() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let t = now();
    let up = jo
        .file_begin(g.general, "empty.txt", "text/plain", 0, sha(b""), t)
        .unwrap();
    assert_eq!((up.offset, up.complete), (0, true));
    // Beginning it again answers the same upload, still complete.
    let again = jo
        .file_begin(g.general, "empty.txt", "text/plain", 0, sha(b""), t)
        .unwrap();
    assert_eq!(again, up);
    // No part fits an empty file.
    assert!(matches!(
        jo.file_part(up.id, 0, b"x", t),
        Err(Error::Request)
    ));
    let signed = message(&g, g.general, 3, &fallback_text(1), t);
    let files = record(&signed, &[("empty.txt", b"")], true);
    jo.send_files(&signed, None, &files, &[up.id], t).unwrap();
    let read = owner.file_read(g.general, [3; 16], 0, 0, t).unwrap();
    assert_eq!(
        (read.offset, read.size, read.data.len(), read.more),
        (0, 0, 0, false)
    );
    assert_eq!(read.sha256, sha(b""));
}

#[test]
fn the_same_bytes_twice_in_one_message_under_one_name_or_two() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let t = now();
    let a = photo();
    // Twice under one name: one upload, named twice.
    let u = upload(&jo, g.general, "same.jpg", &a, t);
    assert_eq!(upload(&jo, g.general, "same.jpg", &a, t), u);
    let first = message(&g, g.general, 3, "twice", t);
    let twice = record(&first, &[("same.jpg", &a), ("same.jpg", &a)], false);
    let ack = jo.send_files(&first, None, &twice, &[u, u], t).unwrap();
    // Under two names: two uploads of the same bytes.
    let (x, y) = (
        upload(&jo, g.general, "one.jpg", &a, t),
        upload(&jo, g.general, "two.jpg", &a, t),
    );
    assert_ne!(x, y);
    let second = message(&g, g.general, 4, "named", t);
    let named = record(&second, &[("one.jpg", &a), ("two.jpg", &a)], false);
    jo.send_files(&second, None, &named, &[x, y], t).unwrap();
    // Each is read back by index.
    for id in [[3; 16], [4; 16]] {
        for index in 0..2 {
            assert_eq!(read_all(&owner, g.general, id, index, t), a);
        }
        assert!(matches!(
            owner.file_read(g.general, id, 2, 0, t),
            Err(Error::Request)
        ));
    }
    // Names come from each record entry (rows: bridge files_live test).
    // A retry of the first message gets its first receipt.
    let resigned = record(&first, &[("same.jpg", &a), ("same.jpg", &a)], false);
    assert_eq!(
        jo.send_files(&first, None, &resigned, &[u, u], t + 1)
            .unwrap(),
        ack
    );
}

#[test]
fn a_purged_file_message_still_answers_its_exact_retry_and_refuses_a_changed_one() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let owner = store.session(g.group, &key(1)).unwrap();
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    let old = t - 3 * 86_400_000;
    let a = photo();
    let ua = upload(&jo, g.general, "p.jpg", &a, old);
    let signed = message(&g, g.general, 3, "old", old);
    let files = record(&signed, &[("p.jpg", &a)], false);
    let first = jo.send_files(&signed, None, &files, &[ua], old).unwrap();
    let revision = owner.view().unwrap().revision;
    owner
        .apply([7; 16], revision, Command::SetRetention { days: 1, now: t })
        .unwrap();
    assert!(matches!(
        owner.file_read(g.general, [3; 16], 0, 0, t),
        Err(Error::Gone)
    ));
    // The same message and file list, signed again, with an upload the
    // server never saw: the first receipt, though the message is purged.
    let resigned = record(&signed, &[("p.jpg", &a)], false);
    assert_eq!(
        jo.send_files(&signed, None, &resigned, &[[0xee; 16]], t)
            .unwrap(),
        first
    );
    // Without its files, or with another list: id_conflict, never a match.
    assert!(matches!(jo.send(&signed, t), Err(Policy(Conflict))));
    let other = record(&signed, &[("q.jpg", &a)], false);
    assert!(matches!(
        jo.send_files(&signed, None, &other, &[[0xee; 16]], t),
        Err(Policy(Conflict))
    ));
    // A plain message purged the same way never matches a retry with files.
    let plain = message(&g, g.general, 4, "plain", old);
    let plain_ack = jo.send(&plain, old);
    assert!(plain_ack.is_ok());
    owner
        .apply(
            [8; 16],
            owner.view().unwrap().revision,
            Command::SetRetention { days: 2, now: t },
        )
        .unwrap();
    let late = record(&plain, &[("p.jpg", &a)], false);
    assert!(matches!(
        jo.send_files(&plain, None, &late, &[[0xee; 16]], t),
        Err(Policy(Conflict))
    ));
}

#[test]
fn a_file_message_is_never_refused_on_usage() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    let t = now();
    let a = photo();
    let ua = upload(&jo, g.general, "p.jpg", &a, t);
    // A policy far below what the Group holds, and read-only.
    let policy = spaces_store::GroupLimits {
        version: 1,
        max_people: 10,
        max_bytes: 1,
        read_only: true,
    };
    store.set_limits(g.group, policy).unwrap();
    let signed = message(&g, g.general, 3, &fallback_text(1), t);
    let files = record(&signed, &[("p.jpg", &a)], true);
    let before = store.usage(g.group).unwrap().logical_bytes;
    let ack = jo.send_files(&signed, None, &files, &[ua], t).unwrap();
    assert_eq!(ack.seq, 1);
    assert!(store.usage(g.group).unwrap().logical_bytes > before);
    assert_eq!(read_all(&jo, g.general, [3; 16], 0, t), a);
}

#[test]
fn an_upload_belongs_to_one_device_of_a_member() {
    use spaces_core::wire::{Challenge, Frame, Login, Proof};
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = setup(&mut store);
    let jo = store.session(g.group, &key(2)).unwrap();
    // Jo's laptop (key 5), approved from Jo's first device.
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let login = Login::AddDevice { member: g.jo };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [5; 16],
        group: Some(g.group),
        body: login.body(&challenge, Some(g.group), [5; 16], &key(5)),
    };
    let proof = Proof::verify(&frame, challenge, 10).unwrap();
    let request = store.request_device(&proof, 10).unwrap();
    jo.apply(
        [9; 16],
        jo.view().unwrap().revision,
        Command::ApproveDevice {
            id: request.id,
            applicant: key(5).public_key(),
            now: 10,
        },
    )
    .unwrap();
    let laptop = store.session(g.group, &key(5)).unwrap();
    let t = now();
    let a = photo();
    let begin = |s: &Session| {
        s.file_begin(g.general, "p.jpg", "image/jpeg", a.len() as u64, sha(&a), t)
            .unwrap()
    };
    let phone_upload = begin(&jo);
    jo.file_part(phone_upload.id, 0, &a[..CHUNK], t).unwrap();
    // The laptop never resumes the phone's upload, nor writes to it.
    let laptop_upload = begin(&laptop);
    assert!(laptop_upload.id != phone_upload.id && laptop_upload.offset == 0);
    assert!(matches!(
        laptop.file_part(phone_upload.id, CHUNK as u64, &a[CHUNK..2 * CHUNK], t),
        Err(Policy(Denied))
    ));
    // Nor sends it: the phone finishes it, the laptop's send naming it is
    // refused, and the phone's own send of it commits.
    let finished = upload(&jo, g.general, "p.jpg", &a, t);
    assert_eq!(finished, phone_upload.id);
    let from_laptop = Message {
        group: g.group,
        channel: g.general,
        id: [7; 16],
        member: g.jo,
        author: key(5).public_key(),
        created: t,
        text: "from the laptop".into(),
    }
    .signed(&key(5))
    .unwrap();
    let files = MessageFiles::for_message(
        &from_laptop,
        vec![File {
            name: "p.jpg".into(),
            r#type: "image/jpeg".into(),
            size: a.len() as u64,
            sha256: sha(&a),
        }],
        false,
    )
    .unwrap()
    .signed_with(&key(5))
    .unwrap();
    assert!(matches!(
        laptop.send_files(&from_laptop, None, &files, &[phone_upload.id], t),
        Err(Error::Request)
    ));
    let signed = message(&g, g.general, 3, "from the phone", t);
    let mine = record(&signed, &[("p.jpg", &a)], false);
    assert_eq!(
        jo.send_files(&signed, None, &mine, &[phone_upload.id], t)
            .unwrap()
            .seq,
        1
    );
}
