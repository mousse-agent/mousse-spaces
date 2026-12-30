//! Long message bodies (Stage L, `parts-v1`, #208): the body goes up as an
//! upload, the send carries the canonical lead-in and the signed body record,
//! and the store checks all three before anything commits.
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        body::{lead_in, Body, CONTINUATION},
        files::CHUNK,
        Hash, Message, MESSAGE,
    },
    Command,
    Error::*,
    Id,
};
use spaces_store::{Error, Error::Policy, Service, Session, SoftwareKey};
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

/// `n` bytes of text with one-, two- and four-byte characters.
fn text(n: usize, seed: char) -> String {
    let mut s = String::new();
    let mut i = 0;
    while s.len() < n {
        s.push([seed, 'é', '😀', ' '][i % 4]);
        i += 1;
    }
    s
}

struct Group {
    root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    jo: Id,
}

fn setup() -> Group {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Group", "Owner").unwrap();
    let jo = store
        .session(g.group, &key(1))
        .unwrap()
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
        root,
        store,
        group: g.group,
        general: g.general,
        jo,
    }
}

/// A signed lead-in and body record of `body`, from Jo.
struct Draft {
    lead: Vec<u8>,
    record: Vec<u8>,
}

impl Group {
    fn jo(&self) -> Session<'_> {
        self.store.session(self.group, &key(2)).unwrap()
    }
    fn draft(&self, id: u8, body: &str, created: u64) -> Draft {
        let lead = Message {
            group: self.group,
            channel: self.general,
            id: [id; 16],
            member: self.jo,
            author: key(2).public_key(),
            created,
            text: lead_in(body).unwrap(),
        }
        .signed(&key(2))
        .unwrap();
        let record = Body::for_message(&lead, body)
            .unwrap()
            .signed_with(&key(2))
            .unwrap();
        Draft { lead, record }
    }
    /// Upload `bytes` as Jo, whole.
    fn upload(&self, bytes: &[u8], now: u64) -> Id {
        let s = self.jo();
        let up = s
            .file_begin(
                self.general,
                "message.txt",
                "text/plain",
                bytes.len() as u64,
                sha(bytes),
                now,
            )
            .unwrap();
        for (i, part) in bytes.chunks(CHUNK).enumerate() {
            s.file_part(up.id, (i * CHUNK) as u64, part, now).unwrap();
        }
        up.id
    }
    fn send(&self, d: &Draft, upload: Id, now: u64) -> spaces_store::Result<spaces_store::Ack> {
        self.jo()
            .send_body(&d.lead, None, None, None, &d.record, upload, now)
    }
    /// The whole body, read back page by page.
    fn read(&self, s: &Session<'_>, message: Id, now: u64) -> spaces_store::Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let page = s.body_read(self.general, message, out.len() as u64, now)?;
            assert!(page.data.len() <= CHUNK);
            out.extend_from_slice(&page.data);
            if !page.more {
                assert_eq!((out.len() as u64, sha(&out)), (page.length, page.sha256));
                return Ok(out);
            }
        }
    }
    fn version(&self) -> i64 {
        let path = self
            .root
            .path()
            .join("spaces")
            .join(hex::encode(self.group))
            .join("space.sqlite");
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap()
    }
}

fn request<T: std::fmt::Debug>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Error::Request))
}

/// A 300 KB body round-trips: history holds the lead-in and the record, and
/// the body reads back whole, in pages, matching the record. Anyone in the
/// channel may read it; the floor rises to Stage L's with the first body.
#[test]
fn a_long_body_round_trips_through_the_store() {
    let g = setup();
    let t = now();
    let before = g.version();
    let body = text(300_000, 'a');
    let d = g.draft(1, &body, t);
    let up = g.upload(body.as_bytes(), t);
    let ack = g.send(&d, up, t).unwrap();
    assert_eq!(g.version() / 16, 3, "the floor rises to L");
    assert_eq!(before / 16, 0);

    let owner = g.store.session(g.group, &key(1)).unwrap();
    let row = owner.history(g.general, None, 12).unwrap().rows.remove(0);
    assert_eq!(row.seq, ack.seq);
    assert_eq!(row.body.as_deref(), Some(d.record.as_slice()));
    let (m, digest) = Message::verify(&row.signed).unwrap();
    assert!(m.text.len() <= MESSAGE && m.text.ends_with(CONTINUATION));
    let rec = Body::verify(row.body.as_ref().unwrap(), &m, digest).unwrap();
    let bytes = g.read(&owner, m.id, t).unwrap();
    assert_eq!(rec.check(&m.text, &bytes).unwrap(), body);
}

/// A retry with the same records answers the first receipt; another body
/// under the same ID is `id_conflict`, live and after retention purged it.
#[test]
fn a_retry_commits_once_and_another_body_conflicts() {
    let g = setup();
    let old = now() - 3 * 86_400_000;
    let body = text(40_000, 'a');
    let d = g.draft(1, &body, old);
    let up = g.upload(body.as_bytes(), old);
    let ack = g.send(&d, up, old).unwrap();
    assert_eq!(g.send(&d, up, old).unwrap(), ack);
    let other = text(40_000, 'b');
    let o = g.draft(1, &other, old);
    let up2 = g.upload(other.as_bytes(), old);
    assert!(matches!(g.send(&o, up2, old), Err(Policy(Conflict))));
    // A plain retry without the body conflicts too.
    assert!(matches!(g.jo().send(&d.lead, old), Err(Policy(Conflict))));

    let owner = g.store.session(g.group, &key(1)).unwrap();
    let rev = owner.view().unwrap().revision;
    let t = now();
    owner
        .apply([9; 16], rev, Command::SetRetention { days: 1, now: t })
        .unwrap();
    // The next write purges the long message and its body.
    let next = Message {
        group: g.group,
        channel: g.general,
        id: [2; 16],
        member: g.jo,
        author: key(2).public_key(),
        created: t,
        text: "next".into(),
    }
    .signed(&key(2))
    .unwrap();
    g.jo().send(&next, t).unwrap();
    assert!(matches!(g.read(&owner, [1; 16], t), Err(Error::Gone)));
    assert_eq!(g.send(&d, up, t).unwrap(), ack);
    assert!(matches!(g.send(&o, up2, t), Err(Policy(Conflict))));
}

/// Nothing commits when the upload or the lead-in does not match.
#[test]
fn a_body_that_does_not_match_commits_nothing() {
    let g = setup();
    let t = now();
    let body = text(300_000, 'a');
    let d = g.draft(1, &body, t);
    // The upload holds other bytes of the same length.
    let other = text(300_000, 'b');
    let wrong = g.upload(other.as_bytes(), t);
    assert!(request(g.send(&d, wrong, t)));
    // An upload not finished yet.
    let s = g.jo();
    let part = s
        .file_begin(
            g.general,
            "message.txt",
            "text/plain",
            body.len() as u64,
            sha(body.as_bytes()),
            t,
        )
        .unwrap();
    s.file_part(part.id, 0, &body.as_bytes()[..CHUNK], t)
        .unwrap();
    assert!(request(g.send(&d, part.id, t)));
    // Someone else's upload of the same bytes.
    let owner = g.store.session(g.group, &key(1)).unwrap();
    let theirs = owner
        .file_begin(
            g.general,
            "message.txt",
            "text/plain",
            body.len() as u64,
            sha(body.as_bytes()),
            t,
        )
        .unwrap();
    for (i, p) in body.as_bytes().chunks(CHUNK).enumerate() {
        owner
            .file_part(theirs.id, (i * CHUNK) as u64, p, t)
            .unwrap();
    }
    assert!(request(g.send(&d, theirs.id, t)));
    // A lead-in that is not the body's canonical one, with a record that
    // otherwise matches the upload.
    let up = g.upload(body.as_bytes(), t);
    let mut bent = lead_in(&body).unwrap();
    bent.replace_range(0..1, "Z");
    let lead = Message {
        group: g.group,
        channel: g.general,
        id: [3; 16],
        member: g.jo,
        author: key(2).public_key(),
        created: t,
        text: bent,
    }
    .signed(&key(2))
    .unwrap();
    let (m, digest) = Message::verify(&lead).unwrap();
    let forged = Body {
        group: m.group,
        channel: m.channel,
        message: m.id,
        lead_in: digest,
        author: m.author,
        length: body.len() as u64,
        sha256: sha(body.as_bytes()),
    }
    .signed_with(&key(2))
    .unwrap();
    assert!(request(
        g.jo().send_body(&lead, None, None, None, &forged, up, t)
    ));
    assert!(g.jo().history(g.general, None, 12).unwrap().rows.is_empty());
    assert_eq!(g.version() / 16, 0, "nothing raised the floor");
    // The right upload still works afterwards.
    g.send(&d, up, t).unwrap();
}

/// Reading a body needs the channel, like the message.
#[test]
fn only_a_reader_of_the_channel_reads_the_body() {
    let mut g = setup();
    let t = now();
    let body = text(40_000, 'a');
    let d = g.draft(1, &body, t);
    let up = g.upload(body.as_bytes(), t);
    g.send(&d, up, t).unwrap();
    let outsider = key(7);
    let other = g.store.create(&outsider, [8; 16], "Other", "Sam").unwrap();
    assert!(g.store.session(g.group, &outsider).is_err());
    let sam = g.store.session(other.group, &outsider).unwrap();
    assert!(sam.body_read(g.general, [1; 16], 0, t).is_err());
    let jo = g.jo();
    assert_eq!(g.read(&jo, [1; 16], t).unwrap(), body.as_bytes());
    // A message without a body reads as missing.
    assert!(matches!(
        jo.body_read(g.general, [9; 16], 0, t),
        Err(Error::Gone)
    ));
}
