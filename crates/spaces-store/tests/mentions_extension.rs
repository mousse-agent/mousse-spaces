//! The mentions extension (`docs/groups-wire-caps.md`, Stage W): mentions
//! beyond the v1 annotation's 32 go in a signed extension record. Each bot is
//! invoked exactly once per message, a retry with the same bytes commits once,
//! and older readers still verify the annotation (bot ID, first 32 mentions).
use spaces_core::{
    wire::{
        mentions::{self, Mentions},
        Challenge, Frame, Login, Message, Meta, Proof,
    },
    Command,
    Error::*,
    Id, Selection,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};

#[path = "old_client.rs"]
mod old_client;

fn key(n: u16) -> SoftwareKey {
    let mut secret = [7; 32];
    secret[..2].copy_from_slice(&n.to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}
const MINA: u16 = 1;
const JO: u16 = 2;
const BOT: u16 = 1000;

fn proof(group: Id, device: &SoftwareKey) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let id = [3; 16];
    let frame = Frame {
        kind: Login::Bot.request_kind().into(),
        id,
        group: Some(group),
        body: Login::Bot.body(&challenge, Some(group), id, device),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

struct Group {
    _root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    owner: Id,
    jo: Id,
    /// Bot IDs, sorted, with the key number of each.
    bots: Vec<(Id, u16)>,
}

/// Mina's Group with Jo and `n` bots, all in general.
fn group(n: u16) -> Group {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
    let mina = store.session(g.group, &key(MINA)).unwrap();
    let rev = || mina.view().unwrap().revision;
    let admit = Command::Admit {
        display: "Jo".into(),
        key: key(JO).public_key(),
        admin: false,
    };
    let jo = mina.apply([2; 16], rev(), admit).unwrap().id;
    let mut bots: Vec<(Id, u16)> = (0..n)
        .map(|i| {
            let mut op = [9; 16];
            op[..2].copy_from_slice(&i.to_be_bytes());
            let register = Command::RegisterBot {
                name: format!("Bot {i}"),
                key: key(BOT + i).public_key(),
            };
            (mina.apply(op, rev(), register).unwrap().id, BOT + i)
        })
        .collect();
    bots.sort();
    Group {
        _root: root,
        store,
        group: g.group,
        general: g.general,
        owner: g.owner,
        jo,
        bots,
    }
}

/// A message's signed bytes, annotation and extension, signed once.
struct Draft {
    raw: Vec<u8>,
    meta: Vec<u8>,
    extension: Option<Vec<u8>>,
}

impl Group {
    fn ids(&self) -> Vec<Id> {
        self.bots.iter().map(|(id, _)| *id).collect()
    }
    fn draft(&self, n: u16, channel: Id, id: u8, mentions: Vec<Id>, bot: Option<Id>) -> Draft {
        let member = if n == MINA { self.owner } else { self.jo };
        let k = key(n);
        let raw = Message {
            group: self.group,
            channel,
            id: [id; 16],
            member,
            author: k.public_key(),
            created: 1,
            text: format!("Message {id}"),
        }
        .signed(&k)
        .unwrap();
        let (head, rest) = mentions::split(mentions);
        let meta = Meta::for_message(&raw, head, bot)
            .unwrap()
            .signed_with(&k)
            .unwrap();
        let extension = (!rest.is_empty()).then(|| {
            Mentions::for_message(&raw, &meta, rest)
                .unwrap()
                .signed_with(&k)
                .unwrap()
        });
        Draft {
            raw,
            meta,
            extension,
        }
    }
    fn send(&self, n: u16, d: &Draft) -> spaces_store::Result<spaces_store::Ack> {
        self.store
            .session(self.group, &key(n))
            .unwrap()
            .send_extended(&d.raw, Some(&d.meta), d.extension.as_deref(), 1)
    }
    /// How many times each bot was mentioned, as its own inbox reports.
    fn inbox(&self) -> Vec<usize> {
        self.bots
            .iter()
            .map(|(_, n)| {
                let session = self.store.bot(&proof(self.group, &key(*n))).unwrap();
                let mut count = 0;
                let mut after = 0;
                loop {
                    let page = session.mentions(after, 12).unwrap();
                    let Some(last) = page.last() else { break };
                    after = last.cursor;
                    count += page.len();
                }
                count
            })
            .collect()
    }
}

fn conflict<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Policy(Conflict)))
}
fn denied<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Policy(Denied)))
}

/// Old cap + 1 and ten times the old cap: every bot is invoked once, history
/// carries both records, and an older reader still verifies the annotation.
#[test]
fn bursts_above_32_mentions_invoke_every_bot_once() {
    for n in [33u16, 320] {
        let g = group(n);
        let d = g.draft(JO, g.general, 1, g.ids(), None);
        let ack = g.send(JO, &d).unwrap();
        assert_eq!(g.inbox(), vec![1; usize::from(n)], "{n} mentions");
        let mina = g.store.session(g.group, &key(MINA)).unwrap();
        let row = mina.history(g.general, None, 12).unwrap().rows.remove(0);
        assert_eq!(row.seq, ack.seq);
        assert!(old_client::old_verify(&row.signed).is_some());
        assert_eq!(row.extension.as_deref(), d.extension.as_deref());
        let (m, digest) = Message::verify(&row.signed).unwrap();
        let meta = row.meta.unwrap();
        let a = Meta::verify(&meta, &m, digest).unwrap();
        let x = Mentions::verify(&row.extension.unwrap(), &m, digest, &meta, &a).unwrap();
        assert_eq!(mentions::merged(&a, Some(&x)), g.ids());
        let old = old_client::old_meta(&meta, (m.group, m.channel, m.id, m.author), digest);
        assert_eq!(old.unwrap().0.len(), 32);
    }
}

/// The client-side contract of section 9.3 at the store: 40 distinct bots,
/// a retry after a lost acknowledgement commits once and notifies no bot twice.
#[test]
fn a_retry_with_the_same_forty_mentions_commits_once() {
    let g = group(40);
    let d = g.draft(JO, g.general, 1, g.ids(), None);
    let ack = g.send(JO, &d).unwrap();
    assert_eq!(g.send(JO, &d).unwrap(), ack);
    assert_eq!(g.inbox(), vec![1; 40]);
    // Bots named only in the extension see why: older readers can't.
    let (last, n) = g.bots[39];
    let session = g.store.bot(&proof(g.group, &key(n))).unwrap();
    let mention = session.mentions(0, 12).unwrap().remove(0);
    assert!(!mention.in_annotation && mention.extension.is_some());
    let (first, n) = g.bots[0];
    let session = g.store.bot(&proof(g.group, &key(n))).unwrap();
    assert!(session.mentions(0, 12).unwrap()[0].in_annotation);
    assert_ne!(first, last);
    // A resend that changes, drops or re-signs the extension never commits.
    let other = g.draft(JO, g.general, 1, g.ids()[..39].to_vec(), None);
    let changed = Draft {
        raw: d.raw.clone(),
        meta: d.meta.clone(),
        extension: Some(
            Mentions::for_message(&d.raw, &d.meta, g.ids()[32..39].to_vec())
                .unwrap()
                .signed_with(&key(JO))
                .unwrap(),
        ),
    };
    assert!(conflict(g.send(JO, &changed)));
    let dropped = Draft {
        extension: None,
        ..changed
    };
    assert!(conflict(g.send(JO, &dropped)));
    assert!(conflict(g.send(JO, &other)));
    assert_eq!(g.inbox(), vec![1; 40]);
}

#[test]
fn an_extension_needs_an_annotation_disjoint_mentions_and_channel_bots() {
    let g = group(40);
    let ids = g.ids();
    let d = g.draft(JO, g.general, 1, ids.clone(), None);
    // No annotation to extend.
    let jo = g.store.session(g.group, &key(JO)).unwrap();
    assert!(denied(jo.send_extended(
        &d.raw,
        None,
        d.extension.as_deref(),
        1
    )));
    // A mention in both records.
    let both = Mentions::for_message(&d.raw, &d.meta, ids[31..].to_vec())
        .unwrap()
        .signed_with(&key(JO))
        .unwrap();
    assert!(denied(jo.send_extended(
        &d.raw,
        Some(&d.meta),
        Some(&both),
        1
    )));
    // Another author's extension.
    let forged = Mentions {
        author: key(MINA).public_key(),
        ..Mentions::for_message(&d.raw, &d.meta, ids[32..].to_vec()).unwrap()
    }
    .signed_with(&key(MINA))
    .unwrap();
    assert!(denied(jo.send_extended(
        &d.raw,
        Some(&d.meta),
        Some(&forged),
        1
    )));
    // A bot outside a private channel, named only in the extension.
    let mina = g.store.session(g.group, &key(MINA)).unwrap();
    let rev = mina.view().unwrap().revision;
    let design = mina
        .apply(
            [5; 16],
            rev,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, g.jo],
                bots: ids[..32].to_vec(),
            }),
        )
        .unwrap()
        .id;
    let outside = g.draft(JO, design, 2, ids.clone(), None);
    assert!(denied(g.send(JO, &outside)));
    let inside = g.draft(JO, design, 3, ids[..32].to_vec(), None);
    assert!(inside.extension.is_none());
    g.send(JO, &inside).unwrap();
    assert!(jo.sent([1; 16]).unwrap().is_none());
    assert!(jo.sent([2; 16]).unwrap().is_none());
}

/// A bot's reply with 40 mentions keeps its bot ID for older readers and
/// invokes no bot.
#[test]
fn a_bot_reply_with_forty_mentions_keeps_its_bot_id() {
    let g = group(41);
    let ids = g.ids();
    let (me, n) = g.bots[40];
    let mina = g.store.session(g.group, &key(MINA)).unwrap();
    let rev = mina.view().unwrap().revision;
    let right = Command::SetAnswerRight {
        bot: me,
        right: spaces_core::rights::AnswerRight {
            everyone: true,
            roles: vec![],
            people: vec![],
        },
    };
    mina.apply([6; 16], rev, right).unwrap();
    let ask = g.draft(JO, g.general, 1, vec![me], None);
    g.send(JO, &ask).unwrap();
    let others: Vec<Id> = ids.iter().copied().filter(|id| *id != me).collect();
    let k = key(n);
    let raw = Message {
        group: g.group,
        channel: g.general,
        id: [2; 16],
        member: g.owner,
        author: k.public_key(),
        created: 1,
        text: "Done".into(),
    }
    .signed(&k)
    .unwrap();
    let (head, rest) = mentions::split(others);
    let meta = Meta::for_message(&raw, head, Some(me))
        .unwrap()
        .signed_with(&k)
        .unwrap();
    let ext = Mentions::for_message(&raw, &meta, rest)
        .unwrap()
        .signed_with(&k)
        .unwrap();
    let bot = g.store.bot(&proof(g.group, &k)).unwrap();
    let ack = bot
        .send_extended(&raw, &meta, Some(&ext), Some([1; 16]), None, None, None, 1)
        .unwrap();
    let again = bot
        .send_extended(&raw, &meta, Some(&ext), Some([1; 16]), None, None, None, 1)
        .unwrap();
    assert_eq!(again, ack);
    // Only Jo's mention invoked a bot.
    let mut expected = vec![0; 41];
    expected[40] = 1;
    assert_eq!(g.inbox(), expected);
    let row = mina.history(g.general, None, 12).unwrap().rows.remove(0);
    let (m, digest) = Message::verify(&row.signed).unwrap();
    let old = old_client::old_meta(
        &row.meta.unwrap(),
        (m.group, m.channel, m.id, m.author),
        digest,
    )
    .unwrap();
    assert_eq!((old.0.len(), old.1), (32, Some(me)));
}
