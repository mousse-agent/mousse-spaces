//! A bot session reads and posts only in its channels, sees people's mentions
//! of it (and, when it asks, other bots' mentions under a person's message)
//! and loses access as soon as it or its owner is removed.
use mousse_net_core::relay_hosted::records::SignedEnvelope;
use spaces_core::{
    wire::{self, pack, Challenge, Frame, Login, Message, Meta, Proof, Value},
    Command::{self, *},
    Error::*,
    Id, Selection,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};

#[path = "old_client.rs"]
mod old_client;

fn key(b: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
}

fn proof(group: Id, device: &SoftwareKey, login: Login) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let id = [3; 16];
    let frame = Frame {
        kind: login.request_kind().into(),
        id,
        group: Some(group),
        body: login.body(&challenge, Some(group), id, device),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

const MINA: u8 = 1;
const JO: u8 = 2;
const BUILD: u8 = 10;
const NOTES: u8 = 11;

/// Atlas: Mina (owner), Jo; Jo's bots Build and Notes. Design has Mina, Jo and Build.
struct Atlas {
    root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    design: Id,
    owner: Id,
    jo: Id,
    build: Id,
    notes: Id,
}

fn atlas() -> Atlas {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
    let mina = store.session(g.group, &key(MINA)).unwrap();
    let jo = mina
        .apply(
            [2; 16],
            1,
            Admit {
                display: "Jo".into(),
                key: key(JO).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let as_jo = store.session(g.group, &key(JO)).unwrap();
    let bot = |op, rev, n: u8, name: &str| {
        as_jo
            .apply(
                [op; 16],
                rev,
                RegisterBot {
                    name: name.into(),
                    key: key(n).public_key(),
                },
            )
            .unwrap()
            .id
    };
    let build = bot(3, 2, BUILD, "Build");
    let notes = bot(4, 3, NOTES, "Notes");
    let design = mina
        .apply(
            [5; 16],
            4,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, jo],
                bots: vec![build],
            }),
        )
        .unwrap()
        .id;
    Atlas {
        root,
        store,
        group: g.group,
        general: g.general,
        design,
        owner: g.owner,
        jo,
        build,
        notes,
    }
}

impl Atlas {
    fn person(&self, n: u8) -> spaces_store::Session<'_> {
        self.store.session(self.group, &key(n)).unwrap()
    }
    fn message(&self, n: u8, channel: Id, id: u8) -> Message {
        let member = if n == MINA { self.owner } else { self.jo };
        Message {
            group: self.group,
            channel,
            id: [id; 16],
            member,
            author: key(n).public_key(),
            created: 1,
            text: format!("Message {id}"),
        }
    }
    /// A signed message and, if it mentions bots or is a bot's, its annotation.
    fn signed(
        &self,
        m: Message,
        n: u8,
        mentions: Vec<Id>,
        bot: Option<Id>,
    ) -> (Vec<u8>, Option<Vec<u8>>) {
        let raw = m.signed(&key(n)).unwrap();
        let meta = (!mentions.is_empty() || bot.is_some()).then(|| {
            Meta::for_message(&raw, mentions, bot)
                .unwrap()
                .signed_with(&key(n))
                .unwrap()
        });
        (raw, meta)
    }
    /// A person's message from device `n`, mentioning these bots.
    fn says(
        &self,
        n: u8,
        channel: Id,
        id: u8,
        mentions: Vec<Id>,
    ) -> spaces_store::Result<spaces_store::Ack> {
        let (raw, meta) = self.signed(self.message(n, channel, id), n, mentions, None);
        self.person(n).send_with(&raw, meta.as_deref(), 1)
    }
    /// A reply signed by bot key `n` and naming bot `bot`, under Jo.
    fn reply(&self, n: u8, bot: Id, channel: Id, id: u8, mentions: Vec<Id>) -> (Vec<u8>, Vec<u8>) {
        let m = Message {
            member: self.jo,
            ..self.message(n, channel, id)
        };
        let (raw, meta) = self.signed(m, n, mentions, Some(bot));
        (raw, meta.unwrap())
    }
}

fn post(
    bot: &spaces_store::BotSession<'_>,
    (raw, meta): (Vec<u8>, Vec<u8>),
) -> spaces_store::Result<spaces_store::Ack> {
    bot.send(&raw, &meta, None, 1)
}

/// A bot's reply answering the mention in message `to`, as every bot reply
/// must (rights::check_reply).
fn answer(
    bot: &spaces_store::BotSession<'_>,
    (raw, meta): (Vec<u8>, Vec<u8>),
    to: u8,
) -> spaces_store::Result<spaces_store::Ack> {
    bot.send(&raw, &meta, Some([to; 16]), 1)
}

impl Atlas {
    /// The owner lets everyone ask `bot`, through the signed setting.
    fn grant(&self, bot: Id, op: u8) {
        self.by(MINA, op, self.right(bot, true, vec![], vec![]))
            .unwrap();
    }
}

fn denied<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Policy(Denied)))
}

#[test]
fn only_a_registered_bot_key_opens_a_bot_session() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let me = build.identity().unwrap();
    assert_eq!((me.bot, me.owner), (a.build, a.jo));
    // A person's device cannot open a bot session, nor a bot a member session.
    assert!(denied(a.store.bot(&proof(a.group, &key(JO), Login::Bot))));
    assert!(denied(a.store.remote(&proof(
        a.group,
        &key(BUILD),
        Login::Open
    ))));
    assert!(denied(a.store.bot(&proof(a.group, &key(99), Login::Bot))));
}

#[test]
fn a_bot_reads_and_posts_only_in_its_channels() {
    let a = atlas();
    let notes = a
        .store
        .bot(&proof(a.group, &key(NOTES), Login::Bot))
        .unwrap();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let ids = |page: spaces_core::wire::directory::Page<
        spaces_core::wire::directory::ChannelSummary,
    >|
     -> Vec<Id> { page.items.iter().map(|c| c.id).collect() };
    assert_eq!(ids(notes.channel_list(None, 24).unwrap()), [a.general]);
    assert_eq!(
        ids(build.channel_list(None, 24).unwrap()),
        [a.general, a.design]
    );
    // Jo asks Build in Design, and anyone may ask it.
    a.grant(a.build, 30);
    a.says(JO, a.design, 9, vec![a.build]).unwrap();
    a.says(JO, a.design, 1, vec![]).unwrap();
    assert!(denied(notes.history(a.design, None, 12)));
    assert_eq!(build.history(a.design, None, 12).unwrap().rows.len(), 2);
    // Outside its channels a bot is denied, even answering a mention there.
    assert!(denied(answer(
        &notes,
        a.reply(NOTES, a.notes, a.design, 2, vec![]),
        9
    )));
    // Where nobody asked it, a bot is denied even with the right granted:
    // no message answered, or one that never mentioned it.
    assert!(denied(post(
        &build,
        a.reply(BUILD, a.build, a.design, 7, vec![])
    )));
    assert!(denied(answer(
        &build,
        a.reply(BUILD, a.build, a.design, 8, vec![]),
        1
    )));
    answer(&build, a.reply(BUILD, a.build, a.design, 3, vec![]), 9).unwrap();
    // A bot signs only as itself, under its owner, and always names itself.
    assert!(denied(answer(
        &build,
        a.reply(BUILD, a.notes, a.design, 4, vec![]),
        9
    )));
    let forged = Message {
        member: a.owner,
        ..a.message(BUILD, a.design, 5)
    };
    let (raw, meta) = a.signed(forged, BUILD, vec![], Some(a.build));
    assert!(denied(build.send(&raw, &meta.unwrap(), Some([9; 16]), 1)));
    let (raw, _) = a.reply(BUILD, a.build, a.design, 6, vec![]);
    assert!(denied(a.person(JO).send(&raw, 1)));
    // A bot's reply is marked as one in the history people read.
    let page = a.person(MINA).history(a.design, None, 12).unwrap();
    let (latest, digest) = Message::verify(&page.rows[0].signed).unwrap();
    let meta = Meta::verify(page.rows[0].meta.as_ref().unwrap(), &latest, digest).unwrap();
    assert_eq!(meta.bot, Some(a.build));
    assert!(page.rows[1].meta.is_none());
}

#[test]
fn a_persons_mention_reaches_the_bot_in_its_channel() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let notes = a
        .store
        .bot(&proof(a.group, &key(NOTES), Login::Bot))
        .unwrap();
    // Notes has no access to Design, so it cannot be mentioned there.
    assert!(denied(a.says(JO, a.design, 1, vec![a.notes])));
    let mut both = vec![a.build, a.notes];
    both.sort();
    a.says(JO, a.general, 2, both).unwrap();
    a.says(JO, a.design, 3, vec![a.build]).unwrap();
    a.says(JO, a.design, 4, vec![]).unwrap();

    let seen = build.mentions(0, 12).unwrap();
    let ids: Vec<Id> = seen
        .iter()
        .map(|m| Message::verify(&m.signed).unwrap().0.id)
        .collect();
    assert_eq!(ids, [[2; 16], [3; 16]]);
    assert_eq!(seen[1].channel, a.design);
    assert!(build.mentions(seen[1].cursor, 12).unwrap().is_empty());
    assert_eq!(build.mentions(seen[0].cursor, 12).unwrap().len(), 1);
    assert_eq!(notes.mentions(0, 12).unwrap().len(), 1);
}

#[test]
fn a_bots_mention_of_another_bot_invokes_it_under_the_persons_message() {
    let a = atlas();
    let calc = a.calc(40);
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.grant(calc, 32);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 2, 1, vec![a.notes])
        .unwrap();
    // A reader that did not ask for bots' mentions never sees one.
    assert!(a.bot(NOTES).mentions(0, 12).unwrap().is_empty());
    assert_eq!(a.asks(NOTES), [(2, Some((a.build, a.jo, [1; 16])), true)]);
    a.ask(NOTES, a.jo, a.notes, a.general, 3, 2, vec![calc])
        .unwrap();
    // The root, Jo's message, is carried through every hop.
    assert_eq!(a.asks(CALC), [(3, Some((a.notes, a.jo, [1; 16])), true)]);
    a.ask(CALC, a.owner, calc, a.general, 4, 3, vec![]).unwrap();
    // A person's mention is as before.
    assert_eq!(a.asks(BUILD), [(1, None, true)]);
    assert_eq!(
        a.person(MINA)
            .history(a.general, None, 12)
            .unwrap()
            .rows
            .len(),
        4
    );
}

#[test]
fn removal_cuts_a_live_bot_session() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let notes = a
        .store
        .bot(&proof(a.group, &key(NOTES), Login::Bot))
        .unwrap();
    a.says(MINA, a.design, 1, vec![a.build]).unwrap();
    assert_eq!(build.mentions(0, 12).unwrap().len(), 1);
    let mina = a.person(MINA);
    let rev = mina.view().unwrap().revision;
    mina.apply([20; 16], rev, RemoveBot(a.build)).unwrap();
    assert!(denied(build.mentions(0, 12)));
    assert!(denied(build.history(a.general, None, 12)));
    assert!(denied(post(
        &build,
        a.reply(BUILD, a.build, a.general, 2, vec![])
    )));
    assert!(denied(a.store.bot(&proof(
        a.group,
        &key(BUILD),
        Login::Bot
    ))));

    // Removing the owner disables the rest of their bots too.
    assert!(notes.channel_list(None, 24).is_ok());
    mina.apply([21; 16], rev + 1, RemoveMember(a.jo)).unwrap();
    assert!(denied(notes.channel_list(None, 24)));
}

#[test]
fn a_committed_reply_is_found_by_id_after_access_changes() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.grant(a.build, 29);
    a.says(JO, a.design, 9, vec![a.build]).unwrap();
    let reply = a.reply(BUILD, a.build, a.design, 1, vec![]);
    let id = Message::verify(&reply.0).unwrap().0.id;
    assert_eq!(build.sent(id).unwrap(), None);
    let ack = answer(&build, reply.clone(), 9).unwrap();
    assert_eq!(build.sent(id).unwrap().map(|s| s.ack), Some(ack.clone()));
    // People and other bots learn nothing about it.
    assert_eq!(a.person(JO).sent(id).unwrap(), None);
    // After losing Design, the status lookup still reports the commit.
    let mina = a.person(MINA);
    let rev = mina.view().unwrap().revision;
    mina.apply(
        [30; 16],
        rev,
        Command::Update(
            a.design,
            Selection {
                name: "Design".into(),
                members: vec![a.owner, a.jo],
                bots: vec![],
            },
        ),
    )
    .unwrap();
    assert_eq!(
        build.sent(id).unwrap().map(|s| (s.ack, s.purged)),
        Some((ack, false))
    );
    assert!(denied(answer(&build, reply, 9)));
}

#[test]
fn clients_from_before_bots_still_read_every_message() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.grant(a.build, 30);
    a.says(JO, a.general, 1, vec![]).unwrap();
    a.says(JO, a.general, 2, vec![a.build]).unwrap();
    answer(
        &build,
        a.reply(BUILD, a.build, a.general, 3, vec![a.notes]),
        2,
    )
    .unwrap();
    let page = a.person(MINA).history(a.general, None, 12).unwrap();
    assert_eq!(page.rows.len(), 3);
    for row in &page.rows {
        assert!(old_client::old_verify(&row.signed).is_some());
    }
    for m in build.mentions(0, 12).unwrap() {
        assert!(old_client::old_verify(&m.signed).is_some());
    }
}

/// An annotation signed by device `n` as `Meta::signed_with` signs one, but
/// without the writer's bounds, so tests can send what an old server refused.
fn annotation(signed: &[u8], n: u8, mentions: &[Id], bot: Option<Id>) -> Vec<u8> {
    let (m, digest) = Message::verify(signed).unwrap();
    let ids = mentions
        .iter()
        .map(|id| Value::Bytes(id.to_vec()))
        .collect();
    let mut fields = vec![
        (1, wire::text("mousse-spaces-message-meta-v1")),
        (2, Value::Uint(1)),
        (3, wire::bytes(&m.group)),
        (4, wire::bytes(&m.channel)),
        (5, wire::bytes(&m.id)),
        (6, wire::bytes(&digest)),
        (7, wire::key(m.author)),
        (8, Value::Array(ids)),
    ];
    if let Some(bot) = bot {
        fields.push((9, wire::bytes(&bot)));
    }
    let record = pack(fields);
    let signature = key(n).sign_raw(&record);
    SignedEnvelope { record, signature }.encode()
}

impl Atlas {
    /// Jo registers `count` more bots; every bot may be mentioned in General.
    fn many_bots(&self, count: u16) -> Vec<Id> {
        let jo = self.person(JO);
        let mut ids: Vec<Id> = (0..count)
            .map(|n| {
                let mut secret = [0x40; 32];
                secret[..2].copy_from_slice(&n.to_be_bytes());
                let mut op = [0x70; 16];
                op[..2].copy_from_slice(&n.to_be_bytes());
                let bot = RegisterBot {
                    name: format!("Bot {n}"),
                    key: SoftwareKey::from_secret_bytes(&secret)
                        .unwrap()
                        .public_key(),
                };
                jo.apply(op, self.revision(), bot).unwrap().id
            })
            .collect();
        ids.push(self.build);
        ids.sort_unstable();
        ids
    }
}

#[test]
fn a_send_over_the_old_annotation_bounds_is_refused_as_before() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.grant(a.build, 30);
    // The unbounded encoder matches the real one where both apply.
    let raw = a.message(JO, a.general, 1).signed(&key(JO)).unwrap();
    let meta = annotation(&raw, JO, &[a.build], None);
    assert_eq!(
        Some(meta.clone()),
        a.signed(a.message(JO, a.general, 1), JO, vec![a.build], None)
            .1
    );
    a.person(JO).send_with(&raw, Some(&meta), 1).unwrap();
    // Old cap + 1 (still under 1,024 bytes), past 1,024 bytes, and 10 times
    // the old cap: refused the way the server always refused them, for a
    // person and for a bot, and nothing is stored.
    // Real bots, so only the old bounds can refuse these sends.
    let bots = a.many_bots(320);
    for (id, count) in [(2u8, 33), (3, 64), (4, 320)] {
        let mentions = bots[..count].to_vec();
        let raw = a.message(JO, a.general, id).signed(&key(JO)).unwrap();
        let meta = annotation(&raw, JO, &mentions, None);
        assert_eq!(meta.len() <= 1024, count == 33, "{count} mentions");
        assert!(denied(a.person(JO).send_with(&raw, Some(&meta), 1)));
        let reply = Message {
            member: a.jo,
            ..a.message(BUILD, a.general, id + 10)
        };
        let raw = reply.signed(&key(BUILD)).unwrap();
        let meta = annotation(&raw, BUILD, &mentions, Some(a.build));
        assert!(denied(build.send(&raw, &meta, Some([1; 16]), 1)));
    }
    let page = a.person(MINA).history(a.general, None, 12).unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(build.mentions(0, 12).unwrap().len(), 1);
}

/// What a client from before Stage R reads from this message and annotation.
fn old_reader(signed: &[u8], meta: &[u8]) -> Option<(Vec<Id>, Option<Id>)> {
    old_client::old_verify(signed)?;
    let (m, digest) = Message::verify(signed).unwrap();
    old_client::old_meta(meta, (m.group, m.channel, m.id, m.author), digest)
}

#[test]
fn clients_from_before_relaxed_readers_read_every_annotation_a_server_stores() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.grant(a.build, 30);
    let bots = a.many_bots(40);
    // `n` bots, Build among them.
    let pick = |n: usize| {
        let mut ids: Vec<Id> = bots.iter().copied().filter(|b| *b != a.build).collect();
        ids.truncate(n - 1);
        ids.push(a.build);
        ids.sort_unstable();
        ids
    };
    // The most a server admits: 32 mentions from a person, and a bot's reply
    // with its bot ID and 32 mentions.
    let mentions = pick(32);
    let raw = a.message(JO, a.general, 1).signed(&key(JO)).unwrap();
    let meta = annotation(&raw, JO, &mentions, None);
    a.person(JO).send_with(&raw, Some(&meta), 1).unwrap();
    let reply = Message {
        member: a.jo,
        ..a.message(BUILD, a.general, 2)
    };
    let raw = reply.signed(&key(BUILD)).unwrap();
    let meta = annotation(&raw, BUILD, &mentions, Some(a.build));
    answer(&build, (raw, meta), 1).unwrap();
    // Over the old bounds: refused, so never served.
    let raw = a.message(JO, a.general, 3).signed(&key(JO)).unwrap();
    let over = annotation(&raw, JO, &pick(33), None);
    assert!(denied(a.person(JO).send_with(&raw, Some(&over), 1)));
    // The frozen decoder is faithful: it refuses what it always refused.
    assert!(old_reader(&raw, &over).is_none());
    // Every history row and every mention a bot reads decodes as before,
    // and authorship reaches the old reader.
    let page = a.person(MINA).history(a.general, None, 12).unwrap();
    assert_eq!(page.rows.len(), 2);
    for row in &page.rows {
        let (seen, bot) = old_reader(&row.signed, row.meta.as_ref().unwrap()).unwrap();
        assert_eq!(seen, mentions);
        let by_bot = Message::verify(&row.signed).unwrap().0.id == [2; 16];
        assert_eq!(bot, by_bot.then_some(a.build));
    }
    let inbox = build.mentions(0, 12).unwrap();
    assert_eq!(inbox.len(), 1);
    for m in &inbox {
        assert_eq!(old_reader(&m.signed, &m.meta).unwrap().0, mentions);
    }
}

#[test]
fn retention_can_delete_messages_with_mentions_and_replies() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.grant(a.build, 30);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    answer(&build, a.reply(BUILD, a.build, a.general, 2, vec![]), 1).unwrap();
    let file = a
        .root
        .path()
        .join("spaces")
        .join(hex::encode(a.group))
        .join("space.sqlite");
    // The same statement a retention purge runs, with and without enforcement.
    for (pragma, cut) in [("ON", 2), ("OFF", 3)] {
        let db = rusqlite::Connection::open(&file).unwrap();
        db.execute_batch(&format!("PRAGMA foreign_keys={pragma}"))
            .unwrap();
        db.execute(
            "DELETE FROM messages WHERE seq<? AND channel=?",
            rusqlite::params![cut, a.general],
        )
        .unwrap();
        let dangling: i64 = db
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(dangling, 0);
    }
    assert!(build.mentions(0, 12).unwrap().is_empty());
    assert!(a
        .person(MINA)
        .history(a.general, None, 12)
        .unwrap()
        .rows
        .is_empty());
}

#[test]
fn a_retry_must_carry_the_same_annotation() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let jo = a.person(JO);
    let conflict = |r: spaces_store::Result<spaces_store::Ack>| matches!(r, Err(Policy(Conflict)));
    // Plain first, then the annotated draft with the same ID.
    let (plain, _) = a.signed(a.message(JO, a.general, 1), JO, vec![], None);
    let (_, meta) = a.signed(a.message(JO, a.general, 1), JO, vec![a.build], None);
    jo.send_with(&plain, None, 1).unwrap();
    assert!(conflict(jo.send_with(&plain, meta.as_deref(), 1)));
    assert!(build.mentions(0, 12).unwrap().is_empty());
    // Annotated first, then a plain or different retry.
    let (raw, meta) = a.signed(a.message(JO, a.general, 2), JO, vec![a.build], None);
    let ack = jo.send_with(&raw, meta.as_deref(), 1).unwrap();
    assert!(conflict(jo.send_with(&raw, None, 1)));
    let mut both = vec![a.build, a.notes];
    both.sort();
    let (_, other) = a.signed(a.message(JO, a.general, 2), JO, both, None);
    assert!(conflict(jo.send_with(&raw, other.as_deref(), 1)));
    assert_eq!(jo.send_with(&raw, meta.as_deref(), 1).unwrap(), ack);
    assert_eq!(build.mentions(0, 12).unwrap().len(), 1);
}

/// Owner decision 10 (`docs/groups-wire-caps.md`, Stage W): purging drops a
/// person's annotation, so after retention an exact retry without it resolves
/// to the original receipt and a byte-identical annotated retry is
/// `id_conflict`, as before message identities.
#[test]
fn purged_annotated_retries_keep_todays_rules() {
    let a = atlas();
    let jo = a.person(JO);
    let conflict = |r: spaces_store::Result<spaces_store::Ack>| matches!(r, Err(Policy(Conflict)));
    let (raw, meta) = a.signed(a.message(JO, a.general, 1), JO, vec![a.build], None);
    let ack = jo.send_with(&raw, meta.as_deref(), 1).unwrap();
    let later = 3 * 86_400_000;
    a.by(
        MINA,
        40,
        SetRetention {
            days: 1,
            now: later,
        },
    )
    .unwrap();
    // The next write purges the message and its annotation.
    let next = Message {
        created: later,
        ..a.message(JO, a.general, 2)
    };
    jo.send(&next.signed(&key(JO)).unwrap(), later).unwrap();
    let page = jo.history_at(a.general, None, 12, later).unwrap();
    assert_eq!((page.rows.len(), page.floor), (1, 1));
    assert_eq!(jo.send_with(&raw, None, later).unwrap(), ack);
    assert!(conflict(jo.send_with(&raw, meta.as_deref(), later)));
    assert_eq!(jo.history_at(a.general, None, 12, later).unwrap().head, 2);
}

#[test]
fn mention_cursors_are_never_reused_after_a_purge() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    let first = build.mentions(0, 12).unwrap()[0].cursor;
    let file = a
        .root
        .path()
        .join("spaces")
        .join(hex::encode(a.group))
        .join("space.sqlite");
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute("DELETE FROM messages", [])
        .unwrap();
    a.says(JO, a.general, 2, vec![a.build]).unwrap();
    let later = build.mentions(first, 12).unwrap();
    assert_eq!(later.len(), 1);
    assert!(later[0].cursor > first);
}

#[test]
fn a_purged_reply_is_still_reported_as_committed() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.grant(a.build, 30);
    a.says(JO, a.general, 9, vec![a.build]).unwrap();
    let reply = a.reply(BUILD, a.build, a.general, 1, vec![]);
    let id = Message::verify(&reply.0).unwrap().0.id;
    let ack = answer(&build, reply.clone(), 9).unwrap();
    let file = a
        .root
        .path()
        .join("spaces")
        .join(hex::encode(a.group))
        .join("space.sqlite");
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute("DELETE FROM messages", [])
        .unwrap();
    let sent = build.sent(id).unwrap().unwrap();
    assert_eq!((sent.ack.clone(), sent.purged), (ack.clone(), true));
    // A retry resolves to the original receipt instead of committing again,
    // also with the mention it answered purged.
    assert_eq!(answer(&build, reply, 9).unwrap(), ack);
    assert!(a
        .person(MINA)
        .history(a.general, None, 12)
        .unwrap()
        .rows
        .is_empty());
}

#[test]
fn the_mention_head_separates_catch_up_from_live_mentions() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    assert_eq!(build.mention_head().unwrap(), 0);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    let head = build.mention_head().unwrap();
    assert_eq!(head, build.mentions(0, 12).unwrap()[0].cursor);
    a.says(JO, a.general, 2, vec![a.build]).unwrap();
    let live = build.mentions(head, 12).unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(Message::verify(&live[0].signed).unwrap().0.id, [2; 16]);
}

#[test]
fn usage_counts_annotations_mentions_and_receipts_past_any_budget() {
    use spaces_store::GroupLimits;
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let used = || a.store.usage(a.group).unwrap().logical_bytes;
    a.grant(a.build, 30);
    let start = used();
    let (raw, meta) = a.signed(a.message(JO, a.general, 1), JO, vec![a.build], None);
    let meta = meta.unwrap();
    let base = 169 + raw.len() as u64;
    // A budget of only the base message, frozen: the annotated message and
    // the bot's reply are still kept, and counted in full.
    let tiny = GroupLimits {
        version: 1,
        max_people: 1,
        max_bytes: start + base,
        read_only: true,
    };
    a.store.set_limits(a.group, tiny).unwrap();
    a.person(JO).send_with(&raw, Some(&meta), 1).unwrap();
    // Message, annotation (message and bot IDs plus its bytes) and one mention.
    let annotated = start + base + 32 + meta.len() as u64 + 40;
    assert_eq!(used(), annotated);

    // A bot reply also keeps a receipt that survives retention.
    let (reply, reply_meta) = a.reply(BUILD, a.build, a.general, 2, vec![]);
    let cost = 169 + reply.len() as u64 + 32 + reply_meta.len() as u64 + 80;
    build.send(&reply, &reply_meta, Some([1; 16]), 1).unwrap();
    assert_eq!(used(), annotated + cost);
    assert_eq!(a.store.limits(a.group).unwrap(), Some(tiny));
}

// ---- Roles and the `answer` right (permissions plan, stage 3) ----------------

use spaces_core::rights::AnswerRight;

impl Atlas {
    fn revision(&self) -> u64 {
        self.person(MINA).view().unwrap().revision
    }
    fn by(&self, n: u8, op: u8, command: Command) -> spaces_store::Result<spaces_store::Receipt> {
        let rev = self.revision();
        self.person(n).apply([op; 16], rev, command)
    }
    fn right(&self, bot: Id, everyone: bool, roles: Vec<Id>, people: Vec<Id>) -> Command {
        SetAnswerRight {
            bot,
            right: AnswerRight {
                everyone,
                roles,
                people,
            },
        }
    }
    fn bot(&self, n: u8) -> spaces_store::BotSession<'_> {
        self.store
            .bot(&proof(self.group, &key(n), Login::Bot))
            .unwrap()
    }
    /// Whether the mention in message `id` is marked allowed for `bot`.
    fn allowed(&self, bot: &spaces_store::BotSession<'_>, id: u8) -> bool {
        let rows = bot.mentions(0, 12).unwrap();
        let row = rows
            .iter()
            .find(|m| Message::verify(&m.signed).unwrap().0.id == [id; 16])
            .unwrap();
        row.allowed
    }
}

#[test]
fn with_no_right_saved_a_bot_answers_nobody_until_an_editor_grants_it() {
    let a = atlas();
    let build = a.bot(BUILD);
    a.says(JO, a.design, 1, vec![a.build]).unwrap();
    // A missing permission denies: the mention is not allowed, and no reply
    // commits, named or not.
    assert!(!a.allowed(&build, 1));
    let (raw, meta) = a.reply(BUILD, a.build, a.design, 2, vec![]);
    assert!(denied(build.send(&raw, &meta, None, 1)));
    assert!(denied(build.send(&raw, &meta, Some([1; 16]), 1)));
    assert!(a
        .person(MINA)
        .answer_right(a.build)
        .unwrap()
        .right
        .is_none());
    // A member who may not edit is told only that they may not ask.
    assert_eq!(
        a.person(JO).answer_right(a.build).unwrap().allowed,
        Some(false)
    );
    // The owner grants it through the normal setting; then it answers.
    a.by(MINA, 20, a.right(a.build, false, vec![], vec![a.jo]))
        .unwrap();
    build.send(&raw, &meta, Some([1; 16]), 1).unwrap();
}

#[test]
fn a_saved_right_decides_whom_the_bot_answers_at_commit() {
    let a = atlas();
    let build = a.bot(BUILD);
    // Only Mina may ask Build.
    a.by(MINA, 20, a.right(a.build, false, vec![], vec![a.owner]))
        .unwrap();
    // Jo, who may not edit, sees no holders, only that Jo may not ask.
    let seen = a.person(JO).answer_right(a.build).unwrap();
    assert_eq!(
        (seen.right, seen.allowed),
        (Some(AnswerRight::default()), Some(false))
    );
    // Mina, the owner, sees who holds it.
    let full = a.person(MINA).answer_right(a.build).unwrap();
    assert_eq!(full.allowed, None);
    assert_eq!(full.right.unwrap().people, vec![a.owner]);
    a.says(JO, a.design, 1, vec![a.build]).unwrap();
    a.says(MINA, a.design, 2, vec![a.build]).unwrap();
    assert!(!a.allowed(&build, 1));
    assert!(a.allowed(&build, 2));
    let (raw, meta) = a.reply(BUILD, a.build, a.design, 3, vec![]);
    // Answering Jo, or naming nothing, is refused; answering Mina commits.
    assert!(denied(build.send(&raw, &meta, Some([1; 16]), 1)));
    assert!(denied(build.send(&raw, &meta, None, 1)));
    // A message that doesn't mention this bot can't stand in.
    a.says(MINA, a.design, 4, vec![]).unwrap();
    assert!(denied(build.send(&raw, &meta, Some([4; 16]), 1)));
    build.send(&raw, &meta, Some([2; 16]), 1).unwrap();
}

#[test]
fn a_right_through_a_role_follows_the_role_and_stops_an_answer_in_progress() {
    let a = atlas();
    let build = a.bot(BUILD);
    let ops = [30; 16];
    a.by(
        MINA,
        21,
        SaveRole {
            role: ops,
            name: "Ops".into(),
            members: vec![a.jo],
        },
    )
    .unwrap();
    a.by(MINA, 22, a.right(a.build, false, vec![ops], vec![]))
        .unwrap();
    a.says(JO, a.design, 1, vec![a.build]).unwrap();
    assert!(a.allowed(&build, 1));
    // The bot starts answering Jo; meanwhile Jo leaves the role.
    let (raw, meta) = a.reply(BUILD, a.build, a.design, 2, vec![]);
    a.by(
        MINA,
        23,
        SaveRole {
            role: ops,
            name: "Ops".into(),
            members: vec![],
        },
    )
    .unwrap();
    assert!(denied(build.send(&raw, &meta, Some([1; 16]), 1)));
    // Back in the role, the same reply commits: the right as it is now.
    a.by(
        MINA,
        24,
        SaveRole {
            role: ops,
            name: "Ops".into(),
            members: vec![a.jo],
        },
    )
    .unwrap();
    build.send(&raw, &meta, Some([1; 16]), 1).unwrap();
    // Removing the role takes it out of the right, which stays saved.
    a.by(MINA, 25, RemoveRole(ops)).unwrap();
    let read = a.person(JO).answer_right(a.build).unwrap();
    assert_eq!(read.right, Some(AnswerRight::default()));
    let (raw, meta) = a.reply(BUILD, a.build, a.design, 3, vec![]);
    assert!(denied(build.send(&raw, &meta, Some([1; 16]), 1)));
}

#[test]
fn an_explicitly_empty_right_answers_nobody_and_everyone_answers_all() {
    let a = atlas();
    let build = a.bot(BUILD);
    a.by(MINA, 20, a.right(a.build, false, vec![], vec![]))
        .unwrap();
    a.says(MINA, a.design, 1, vec![a.build]).unwrap();
    assert!(!a.allowed(&build, 1));
    let (raw, meta) = a.reply(BUILD, a.build, a.design, 2, vec![]);
    assert!(denied(build.send(&raw, &meta, Some([1; 16]), 1)));
    a.by(MINA, 21, a.right(a.build, true, vec![], vec![]))
        .unwrap();
    build.send(&raw, &meta, Some([1; 16]), 1).unwrap();
}

#[test]
fn only_the_owner_and_admins_change_roles_and_rights_at_the_current_revision() {
    let a = atlas();
    let role = SaveRole {
        role: [31; 16],
        name: "Ops".into(),
        members: vec![],
    };
    assert!(denied(a.by(JO, 20, role.clone())));
    assert!(denied(a.by(JO, 21, a.right(a.build, true, vec![], vec![]))));
    // An old revision changes nothing.
    let stale = a.revision() - 1;
    assert!(matches!(
        a.person(MINA).apply([22; 16], stale, role.clone()),
        Err(Policy(Stale))
    ));
    a.by(MINA, 23, role).unwrap();
    // Names are unique, ignoring case; a right names only what exists.
    assert!(matches!(
        a.by(
            MINA,
            24,
            SaveRole {
                role: [32; 16],
                name: "ops".into(),
                members: vec![]
            }
        ),
        Err(Policy(NameUnavailable))
    ));
    assert!(denied(a.by(
        MINA,
        25,
        a.right(a.build, false, vec![[99; 16]], vec![])
    )));
    assert!(denied(a.by(
        MINA,
        26,
        a.right(a.build, false, vec![], vec![[98; 16]])
    )));
    assert!(denied(a.by(
        MINA,
        27,
        SaveRole {
            role: [33; 16],
            name: "X".into(),
            members: vec![[97; 16]]
        }
    )));
    // Every member reads the roles.
    let list = a.person(JO).roles().unwrap();
    assert_eq!(list.roles.len(), 1);
    assert_eq!(list.revision, a.revision());
}

#[test]
fn leaving_ends_roles_and_rights_by_name_and_coming_back_starts_with_nothing() {
    let a = atlas();
    let ops = [30; 16];
    // A bot of Mina's, so it stays when Jo leaves.
    let helper = a
        .by(
            MINA,
            19,
            RegisterBot {
                name: "Helper".into(),
                key: key(12).public_key(),
            },
        )
        .unwrap()
        .id;
    a.by(
        MINA,
        21,
        SaveRole {
            role: ops,
            name: "Ops".into(),
            members: vec![a.jo],
        },
    )
    .unwrap();
    a.by(
        MINA,
        22,
        a.right(helper, false, vec![ops], vec![a.jo, a.owner]),
    )
    .unwrap();
    a.by(MINA, 23, RemoveMember(a.jo)).unwrap();
    let list = a.person(MINA).roles().unwrap();
    assert!(list.roles[0].members.is_empty());
    let read = a.person(MINA).answer_right(helper).unwrap().right.unwrap();
    assert_eq!(read.people, vec![a.owner]);
    assert_eq!(read.roles, vec![ops]);
    // Jo's own bot left with Jo, and its right with it.
    assert!(denied(a.person(MINA).answer_right(a.build)));
}

#[test]
fn a_group_with_rights_is_marked_so_an_older_build_cannot_open_it() {
    let a = atlas();
    let path = a
        .root
        .path()
        .join("spaces")
        .join(hex::encode(a.group))
        .join("space.sqlite");
    let version = || {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    let before = version();
    assert!(matches!(before, 2 | 3));
    a.by(
        MINA,
        20,
        SaveRole {
            role: [30; 16],
            name: "Ops".into(),
            members: vec![],
        },
    )
    .unwrap();
    // Older builds accept only 1, 2 and 3.
    assert_eq!(version(), before + 2);
    // This build still opens it, with its roles.
    let Atlas {
        root, store, group, ..
    } = a;
    drop(store);
    let store = Service::open(root.path()).unwrap();
    assert_eq!(
        store
            .session(group, &key(MINA))
            .unwrap()
            .roles()
            .unwrap()
            .roles
            .len(),
        1
    );
}

#[test]
fn a_non_editor_runner_and_a_demoted_editor_see_no_holders() {
    let a = atlas();
    // Jo owns and runs Build; only Jo may ask it.
    a.by(MINA, 40, a.right(a.build, false, vec![], vec![a.jo]))
        .unwrap();
    // Running or owning a bot gives no holder list (D2): Jo is told only
    // that Jo may ask.
    let seen = a.person(JO).answer_right(a.build).unwrap();
    assert_eq!(seen.right, Some(AnswerRight::default()));
    assert_eq!(seen.allowed, Some(true));
    // The bot itself reads neither rights nor roles.
    let as_bot = a.store.session(a.group, &key(BUILD)).unwrap();
    assert!(denied(as_bot.answer_right(a.build)));
    assert!(denied(as_bot.roles()));
    // As an admin Jo sees the holders; demoted, the very next read has none:
    // no late list, nothing restored.
    a.by(
        MINA,
        41,
        SetAdmin {
            member: a.jo,
            admin: true,
        },
    )
    .unwrap();
    let editor = a.person(JO).answer_right(a.build).unwrap();
    assert_eq!(editor.right.unwrap().people, vec![a.jo]);
    assert_eq!(editor.allowed, None);
    a.by(
        MINA,
        42,
        SetAdmin {
            member: a.jo,
            admin: false,
        },
    )
    .unwrap();
    let demoted = a.person(JO).answer_right(a.build).unwrap();
    assert_eq!(demoted.right, Some(AnswerRight::default()));
    assert_eq!(demoted.allowed, Some(true));
}

// ---- Bots asking bots ---------------------------------------------------------

const CALC: u8 = 12;
const KAI: u8 = 3;

impl Atlas {
    /// Mina's own bot Calc, in General only.
    fn calc(&self, op: u8) -> Id {
        self.by(
            MINA,
            op,
            RegisterBot {
                name: "Calc".into(),
                key: key(CALC).public_key(),
            },
        )
        .unwrap()
        .id
    }
    /// Device `n`, as member `member`, mentions these bots.
    fn says_as(
        &self,
        n: u8,
        member: Id,
        channel: Id,
        id: u8,
        mut mentions: Vec<Id>,
    ) -> spaces_store::Result<spaces_store::Ack> {
        mentions.sort();
        let m = Message {
            member,
            ..self.message(n, channel, id)
        };
        let (raw, meta) = self.signed(m, n, mentions, None);
        self.person(n).send_with(&raw, meta.as_deref(), 1)
    }
    /// A reply as message `id` by bot key `n` (bot `bot` of `member`),
    /// naming these bots.
    fn signed_ask(
        &self,
        n: u8,
        member: Id,
        bot: Id,
        channel: Id,
        id: u8,
        mut mentions: Vec<Id>,
    ) -> (Vec<u8>, Vec<u8>) {
        mentions.sort();
        let m = Message {
            member,
            ..self.message(n, channel, id)
        };
        let (raw, meta) = self.signed(m, n, mentions, Some(bot));
        (raw, meta.unwrap())
    }
    /// [`Self::signed_ask`], sent as the answer to message `to`.
    #[allow(clippy::too_many_arguments)]
    fn ask(
        &self,
        n: u8,
        member: Id,
        bot: Id,
        channel: Id,
        id: u8,
        to: u8,
        mentions: Vec<Id>,
    ) -> spaces_store::Result<spaces_store::Ack> {
        let (raw, meta) = self.signed_ask(n, member, bot, channel, id, mentions);
        self.bot(n).send(&raw, &meta, Some([to; 16]), 1)
    }
    /// What bot key `n` reads with bots' mentions: each message's first ID
    /// byte, its origin (calling bot, root's author, root) and `allowed`.
    #[allow(clippy::type_complexity)]
    fn asks(&self, n: u8) -> Vec<(u8, Option<(Id, Id, Id)>, bool)> {
        self.bot(n)
            .mentions_with(0, 12, true)
            .unwrap()
            .iter()
            .map(|m| {
                let id = Message::verify(&m.signed).unwrap().0.id[0];
                let ask = m.ask.as_ref().map(|k| {
                    let root = Message::verify(&k.root).unwrap().0;
                    assert_eq!(root.member, k.asker);
                    (k.caller, k.asker, root.id)
                });
                (id, ask, m.allowed)
            })
            .collect()
    }
    /// The bots a stored message's signed annotation names.
    fn named(&self, channel: Id, id: u8) -> Vec<Id> {
        let rows = self.person(MINA).history(channel, None, 12).unwrap().rows;
        let row = rows
            .iter()
            .find(|r| Message::verify(&r.signed).unwrap().0.id == [id; 16])
            .unwrap();
        let (m, digest) = Message::verify(&row.signed).unwrap();
        Meta::verify(row.meta.as_ref().unwrap(), &m, digest)
            .unwrap()
            .mentions
    }
    fn file(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(
            self.root
                .path()
                .join("spaces")
                .join(hex::encode(self.group))
                .join("space.sqlite"),
        )
        .unwrap()
    }
}

/// A bot asked by another bot reads no files of the person's message the
/// chain started from: file reads follow people's mentions only.
#[test]
fn a_bot_asked_by_a_bot_cannot_read_the_files_of_the_root_message() {
    use sha2::{Digest, Sha256};
    use spaces_core::wire::files::{File, MessageFiles};
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    let jo = a.person(JO);
    let bytes = b"secret plan".to_vec();
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    let up = jo
        .file_begin(
            a.general,
            "plan.txt",
            "text/plain",
            bytes.len() as u64,
            sha,
            1,
        )
        .unwrap();
    jo.file_part(up.id, 0, &bytes, 1).unwrap();
    let (raw, meta) = a.signed(a.message(JO, a.general, 20), JO, vec![a.build], None);
    let file = File {
        name: "plan.txt".into(),
        r#type: "text/plain".into(),
        size: bytes.len() as u64,
        sha256: sha,
    };
    let record = MessageFiles::for_message(&raw, vec![file], false)
        .unwrap()
        .signed_with(&key(JO))
        .unwrap();
    jo.send_files(&raw, meta.as_deref(), &record, &[up.id], 1)
        .unwrap();
    // Build, mentioned by Jo, asks Notes in its reply.
    a.ask(BUILD, a.jo, a.build, a.general, 21, 20, vec![a.notes])
        .unwrap();
    let asked = a.asks(NOTES);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].1.map(|(_, _, root)| root), Some([20; 16]));
    // Its feed row (Build's reply) carries no file record, and neither does
    // its history; the root it carries is the person's signed message and
    // annotation alone, with no record beside them.
    let notes = a.bot(NOTES);
    let row = &notes.mentions_with(0, 12, true).unwrap()[0];
    assert!(row.files.is_none());
    let root = row.ask.as_ref().unwrap();
    assert_eq!((&root.root, Some(&root.root_meta)), (&raw, meta.as_ref()));
    // Build's reply has no file record for anyone, a person included.
    let rows = jo.history(a.general, None, 12).unwrap().rows;
    let reply = rows
        .iter()
        .find(|r| Message::verify(&r.signed).unwrap().0.id == [21; 16])
        .unwrap();
    assert!(reply.files.is_none());
    let history = notes.history(a.general, None, 12).unwrap().rows;
    assert!(history.iter().all(|r| r.files.is_none()));
    assert!(a.bot(BUILD).mentions(0, 12).unwrap()[0].files.is_some());
    let now = 2;
    assert!(a
        .bot(BUILD)
        .file_read(a.general, [20; 16], 0, 0, now)
        .is_ok());
    assert!(denied(
        a.bot(NOTES).file_read(a.general, [20; 16], 0, 0, now)
    ));
    assert!(denied(
        a.bot(NOTES).file_read(a.general, [21; 16], 0, 0, now)
    ));
}

#[test]
fn loops_and_self_mentions_end_without_any_limit() {
    let a = atlas();
    let calc = a.calc(40);
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.grant(calc, 32);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    // Build names itself and Notes: only Notes is invoked.
    a.ask(
        BUILD,
        a.jo,
        a.build,
        a.general,
        2,
        1,
        vec![a.build, a.notes],
    )
    .unwrap();
    // Notes names Build back (the root named it) and Calc.
    a.ask(NOTES, a.jo, a.notes, a.general, 3, 2, vec![a.build, calc])
        .unwrap();
    // Calc names both again: each was invoked under this root already.
    a.ask(CALC, a.owner, calc, a.general, 4, 3, vec![a.build, a.notes])
        .unwrap();
    assert_eq!(a.asks(BUILD), [(1, None, true)]);
    assert_eq!(a.asks(NOTES).len(), 1);
    assert_eq!(a.asks(CALC).len(), 1);
    // Every reply committed, its skipped mentions kept in its annotation.
    let mut both = vec![a.build, a.notes];
    both.sort();
    assert_eq!(a.named(a.general, 4), both);
    // Nothing is pending for any of them, so the loop is over.
    assert!(denied(a.ask(BUILD, a.jo, a.build, a.general, 5, 4, vec![])));
}

#[test]
fn fan_in_repeats_and_an_exact_resend_invoke_once() {
    let a = atlas();
    let calc = a.calc(40);
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.grant(calc, 32);
    a.says_as(JO, a.jo, a.general, 1, vec![a.build, a.notes])
        .unwrap();
    let first = a.signed_ask(BUILD, a.jo, a.build, a.general, 2, vec![calc]);
    let ack = a
        .bot(BUILD)
        .send(&first.0, &first.1, Some([1; 16]), 1)
        .unwrap();
    // Two callers, and a second reply to the same mention, name Calc.
    a.ask(NOTES, a.jo, a.notes, a.general, 3, 1, vec![calc])
        .unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 4, 1, vec![calc])
        .unwrap();
    assert_eq!(a.asks(CALC), [(2, Some((a.build, a.jo, [1; 16])), true)]);
    let head = a.bot(CALC).mention_head().unwrap();
    // An exact resend answers from its receipt and records nothing new.
    let again = a.bot(BUILD).send(&first.0, &first.1, Some([1; 16]), 1);
    assert_eq!(again.unwrap(), ack);
    assert_eq!(a.bot(CALC).mention_head().unwrap(), head);
    assert_eq!(a.asks(CALC).len(), 1);
}

#[test]
fn bots_mentions_replay_with_the_same_cursors_and_older_readers_page_past_them() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 2, 1, vec![a.notes])
        .unwrap();
    a.says(MINA, a.general, 3, vec![a.notes]).unwrap();
    let notes = a.bot(NOTES);
    let all = notes.mentions_with(0, 12, true).unwrap();
    let cursors: Vec<u64> = all.iter().map(|m| m.cursor).collect();
    assert_eq!(cursors.len(), 2);
    // Read again, from the start or one row at a time: the same rows.
    let again: Vec<u64> = notes
        .mentions_with(0, 12, true)
        .unwrap()
        .iter()
        .map(|m| m.cursor)
        .collect();
    assert_eq!(again, cursors);
    let one = notes.mentions_with(0, 1, true).unwrap();
    assert_eq!(
        one.iter().map(|m| m.cursor).collect::<Vec<_>>(),
        [cursors[0]]
    );
    let next = notes.mentions_with(cursors[0], 1, true).unwrap();
    assert_eq!(
        next.iter().map(|m| m.cursor).collect::<Vec<_>>(),
        [cursors[1]]
    );
    // Without bots, the person's mention alone, with its own cursor.
    let old = notes.mentions(0, 1).unwrap();
    assert_eq!(
        old.iter().map(|m| m.cursor).collect::<Vec<_>>(),
        [cursors[1]]
    );
    assert!(old[0].ask.is_none());
    assert!(notes.mentions(cursors[1], 12).unwrap().is_empty());
}

#[test]
fn an_older_build_neither_delivers_nor_accepts_a_reply_to_a_bots_mention() {
    let a = atlas();
    let calc = a.calc(40);
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.grant(calc, 32);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    // A cursor Notes saved before the bots asked each other.
    let before = a.bot(NOTES).mention_head().unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 2, 1, vec![a.notes])
        .unwrap();
    a.ask(NOTES, a.jo, a.notes, a.general, 3, 2, vec![calc])
        .unwrap();
    let db = a.file();
    for bot in [a.notes, calc] {
        // The feed query of a build from before bots' mentions.
        let rows: i64 = db
            .query_row(
                "SELECT count(*) FROM (SELECT x.seq,m.channel,m.seq,m.committed,m.signed,a.signed,
                 m.member FROM mentions x JOIN messages m ON m.id=x.message
                 JOIN message_meta a ON a.message=m.id WHERE x.bot=? AND x.seq>? ORDER BY x.seq)",
                rusqlite::params![bot, 0],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows, 0);
    }
    // Its check_reply lookup finds no mention to answer.
    for (bot, message) in [(a.notes, [2u8; 16]), (calc, [3u8; 16])] {
        let found: Option<Id> = db
            .query_row(
                "SELECT m.member FROM mentions x JOIN messages m ON m.id=x.message
                 WHERE x.bot=? AND x.message=? AND m.channel=?",
                rusqlite::params![bot, message, a.general],
                |r| r.get(0),
            )
            .ok();
        assert_eq!(found, None);
    }
    // The person's mention is still there for it.
    let people: i64 = db
        .query_row(
            "SELECT count(*) FROM mentions WHERE bot=?",
            [a.build],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(people, 1);
    drop(db);

    // A person's mention of Notes after the chain works as before for it.
    a.says(MINA, a.general, 4, vec![a.notes]).unwrap();
    let db = a.file();
    // The rows are bound before the statement they borrow from is dropped.
    #[allow(clippy::let_and_return)]
    let old_feed = |after: u64| -> Vec<(Id, Id)> {
        let mut q = db
            .prepare(
                "SELECT x.seq,m.channel,m.seq,m.committed,m.signed,a.signed,m.member FROM mentions x
                 JOIN messages m ON m.id=x.message JOIN message_meta a ON a.message=m.id
                 WHERE x.bot=? AND x.seq>? ORDER BY x.seq",
            )
            .unwrap();
        let rows = q
            .query_map(rusqlite::params![a.notes, after as i64], |r| {
                Ok((r.get::<_, Vec<u8>>(4)?, r.get::<_, Id>(6)?))
            })
            .unwrap()
            .map(|row| {
                let (signed, member) = row.unwrap();
                (Message::verify(&signed).unwrap().0.id, member)
            })
            .collect();
        rows
    };
    assert_eq!(old_feed(0), [([4; 16], a.owner)]);
    assert_eq!(old_feed(before), [([4; 16], a.owner)]);
    let found: Option<Id> = db
        .query_row(
            "SELECT m.member FROM mentions x JOIN messages m ON m.id=x.message
             WHERE x.bot=? AND x.message=? AND m.channel=?",
            rusqlite::params![a.notes, [4u8; 16], a.general],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(found, Some(a.owner));
    // The current build answers it.
    a.ask(NOTES, a.jo, a.notes, a.general, 5, 4, vec![])
        .unwrap();
}

#[test]
fn people_and_bots_mentions_share_one_increasing_cursor() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.says(MINA, a.general, 1, vec![a.notes]).unwrap();
    a.says(JO, a.general, 2, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 3, 2, vec![a.notes])
        .unwrap();
    a.says(MINA, a.general, 4, vec![a.notes]).unwrap();
    let notes = a.bot(NOTES);
    let all = notes.mentions_with(0, 12, true).unwrap();
    let ids: Vec<u8> = all
        .iter()
        .map(|m| Message::verify(&m.signed).unwrap().0.id[0])
        .collect();
    assert_eq!(ids, [1, 3, 4]);
    let cursors: Vec<u64> = all.iter().map(|m| m.cursor).collect();
    assert!(cursors.windows(2).all(|w| w[0] < w[1]), "{cursors:?}");
    // The person's mention after the bot's has the higher cursor, and the
    // head counts both.
    assert_eq!(notes.mention_head().unwrap(), cursors[2]);
    // Paging one row at a time across both tables keeps that order.
    let mut after = 0;
    let mut paged = Vec::new();
    while let Some(m) = notes.mentions_with(after, 1, true).unwrap().pop() {
        after = m.cursor;
        paged.push(m.cursor);
    }
    assert_eq!(paged, cursors);
    // Without bots: the people's rows with the same cursors.
    let old: Vec<u64> = notes
        .mentions(0, 12)
        .unwrap()
        .iter()
        .map(|m| m.cursor)
        .collect();
    assert_eq!(old, [cursors[0], cursors[2]]);
}

#[test]
fn both_the_roots_author_and_the_calling_bots_owner_must_be_allowed() {
    let a = atlas();
    let calc = a.calc(40);
    a.grant(a.build, 30);
    a.grant(calc, 31);
    // Only Mina may ask Notes.
    a.by(MINA, 32, a.right(a.notes, false, vec![], vec![a.owner]))
        .unwrap();
    // Mina asks Jo's Build, which asks Notes: Jo, its owner, may not.
    a.says(MINA, a.general, 1, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 2, 1, vec![a.notes])
        .unwrap();
    // Jo asks Mina's Calc, which asks Notes: Jo, the root's author, may not.
    a.says(JO, a.general, 3, vec![calc]).unwrap();
    a.ask(CALC, a.owner, calc, a.general, 4, 3, vec![a.notes])
        .unwrap();
    assert_eq!(
        a.asks(NOTES),
        [
            (2, Some((a.build, a.owner, [1; 16])), false),
            (4, Some((calc, a.jo, [3; 16])), false)
        ]
    );
    let (raw, meta) = a.signed_ask(NOTES, a.jo, a.notes, a.general, 5, vec![]);
    let notes = a.bot(NOTES);
    assert!(denied(notes.send(&raw, &meta, Some([2; 16]), 1)));
    assert!(denied(notes.send(&raw, &meta, Some([4; 16]), 1)));
    // Once Jo may ask Notes too, both are answered.
    a.by(
        MINA,
        33,
        a.right(a.notes, false, vec![], vec![a.owner, a.jo]),
    )
    .unwrap();
    assert!(a.asks(NOTES).iter().all(|(.., allowed)| *allowed));
    notes.send(&raw, &meta, Some([2; 16]), 1).unwrap();
    a.ask(NOTES, a.jo, a.notes, a.general, 6, 4, vec![])
        .unwrap();
}

#[test]
fn a_revoked_right_stops_the_next_hop() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 2, 1, vec![a.notes])
        .unwrap();
    assert!(a.asks(NOTES)[0].2);
    a.by(MINA, 32, a.right(a.notes, false, vec![], vec![]))
        .unwrap();
    assert!(!a.asks(NOTES)[0].2);
    let (raw, meta) = a.signed_ask(NOTES, a.jo, a.notes, a.general, 3, vec![]);
    assert!(denied(a.bot(NOTES).send(&raw, &meta, Some([2; 16]), 1)));
    a.grant(a.notes, 33);
    a.bot(NOTES).send(&raw, &meta, Some([2; 16]), 1).unwrap();
}

#[test]
fn a_removed_root_author_or_calling_bot_stops_the_next_hop() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    let kai = a
        .by(
            MINA,
            32,
            Admit {
                display: "Kai".into(),
                key: key(KAI).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    // Kai asks Build, which asks Notes; then Kai is removed.
    a.says_as(KAI, kai, a.general, 1, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 2, 1, vec![a.notes])
        .unwrap();
    // Jo asks Build again, which asks Notes; then Build is removed.
    a.says(JO, a.general, 3, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 4, 3, vec![a.notes])
        .unwrap();
    assert!(a.asks(NOTES).iter().all(|(.., allowed)| *allowed));
    a.by(MINA, 33, RemoveMember(kai)).unwrap();
    let notes = a.bot(NOTES);
    let (raw, meta) = a.signed_ask(NOTES, a.jo, a.notes, a.general, 5, vec![]);
    assert!(denied(notes.send(&raw, &meta, Some([2; 16]), 1)));
    a.by(MINA, 34, RemoveBot(a.build)).unwrap();
    assert!(a.asks(NOTES).iter().all(|(.., allowed)| !*allowed));
    assert!(denied(notes.send(&raw, &meta, Some([4; 16]), 1)));
}

#[test]
fn a_calling_bot_that_loses_the_channel_stops_the_next_hop() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    // Notes is not in Design: Build can't name it there at all.
    a.says(JO, a.design, 1, vec![a.build]).unwrap();
    let outside = a.ask(BUILD, a.jo, a.build, a.design, 2, 1, vec![a.notes]);
    assert!(denied(outside));
    assert!(a.asks(NOTES).is_empty());
    let design = |op: u8, bots: Vec<Id>| {
        a.by(
            MINA,
            op,
            Command::Update(
                a.design,
                Selection {
                    name: "Design".into(),
                    members: vec![a.owner, a.jo],
                    bots,
                },
            ),
        )
        .unwrap();
    };
    design(32, vec![a.build, a.notes]);
    a.ask(BUILD, a.jo, a.build, a.design, 3, 1, vec![a.notes])
        .unwrap();
    assert!(a.asks(NOTES)[0].2);
    // Build loses Design before Notes answers.
    design(33, vec![a.notes]);
    assert!(!a.asks(NOTES)[0].2);
    let (raw, meta) = a.signed_ask(NOTES, a.jo, a.notes, a.design, 4, vec![]);
    assert!(denied(a.bot(NOTES).send(&raw, &meta, Some([3; 16]), 1)));
}

#[test]
fn a_purged_root_ends_the_chain() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    a.ask(BUILD, a.jo, a.build, a.general, 2, 1, vec![a.notes])
        .unwrap();
    a.file()
        .execute("DELETE FROM messages WHERE id=?", [[1u8; 16]])
        .unwrap();
    // The mention is still stored, but never delivered nor answered, and
    // never read as a person's mention.
    assert!(a.asks(NOTES).is_empty());
    assert!(a.bot(NOTES).mentions(0, 12).unwrap().is_empty());
    let (raw, meta) = a.signed_ask(NOTES, a.jo, a.notes, a.general, 3, vec![]);
    assert!(denied(a.bot(NOTES).send(&raw, &meta, Some([2; 16]), 1)));
    // Purging the reply takes its origin with it.
    a.file()
        .execute("DELETE FROM messages WHERE id=?", [[2u8; 16]])
        .unwrap();
    let left: i64 = a
        .file()
        .query_row("SELECT count(*) FROM bot_asks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0);
}

/// The server's gate double: unconfirmed for one person, denied for
/// another, confirmed for everyone else.
struct Gate {
    unconfirmed: Option<Id>,
    denied: Option<Id>,
}
impl spaces_store::Answers for Gate {
    fn may_ask(&mut self, _: Id, member: Id) -> Result<(), spaces_store::Refused> {
        if Some(member) == self.unconfirmed {
            Err(spaces_store::Refused::Unconfirmed)
        } else if Some(member) == self.denied {
            Err(spaces_store::Refused::Denied)
        } else {
            Ok(())
        }
    }
}

#[test]
fn in_a_keeper_named_group_both_people_must_be_confirmed() {
    use spaces_core::wire::genesis::{GenesisRecord, Keepers};
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    let signed = GenesisRecord {
        group: a.group,
        owner_device: key(MINA).public_key(),
        owner_stay: a.owner,
        writer: key(60).public_key().fingerprint(),
        created_at: 1,
        keepers: Some(Keepers {
            keeper: key(99).public_key(),
            witness: key(97).public_key(),
        }),
        local: false,
    }
    .signed_with(&key(MINA))
    .unwrap();
    a.person(MINA).submit_genesis(&signed).unwrap();
    // Mina asks Jo's Build, which asks Notes.
    a.says(MINA, a.general, 1, vec![a.build]).unwrap();
    let (raw, meta) = a.signed_ask(BUILD, a.jo, a.build, a.general, 2, vec![a.notes]);
    let all = || Gate {
        unconfirmed: None,
        denied: None,
    };
    a.bot(BUILD)
        .send_answered(&raw, &meta, Some([1; 16]), Some(&mut all()), 1)
        .unwrap();
    let notes = a.bot(NOTES);
    let (raw, meta) = a.signed_ask(NOTES, a.jo, a.notes, a.general, 3, vec![]);
    let gate = |unconfirmed, denied| Gate {
        unconfirmed,
        denied,
    };
    for (g, code) in [
        (gate(Some(a.owner), None), "unconfirmed"),
        (gate(Some(a.jo), None), "unconfirmed"),
        (gate(None, Some(a.jo)), "denied"),
    ] {
        let mut g = g;
        let r = notes.send_answered(&raw, &meta, Some([2; 16]), Some(&mut g), 1);
        match code {
            "unconfirmed" => assert!(matches!(r, Err(spaces_store::Error::Unconfirmed))),
            _ => assert!(denied(r)),
        }
    }
    assert!(matches!(
        notes.send_answered(&raw, &meta, Some([2; 16]), None, 1),
        Err(spaces_store::Error::Unconfirmed)
    ));
    notes
        .send_answered(&raw, &meta, Some([2; 16]), Some(&mut all()), 1)
        .unwrap();
}

#[test]
fn a_bot_reads_the_files_of_the_message_that_mentions_it_and_no_others() {
    use sha2::{Digest, Sha256};
    use spaces_core::wire::files::{File, MessageFiles};
    let a = atlas();
    let jo = a.person(JO);
    let bytes = b"build log".to_vec();
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    let with_file = |id: u8, mentions: Vec<Id>| {
        let up = jo
            .file_begin(
                a.design,
                "log.txt",
                "text/plain",
                bytes.len() as u64,
                sha,
                1,
            )
            .unwrap();
        jo.file_part(up.id, 0, &bytes, 1).unwrap();
        let (raw, meta) = a.signed(a.message(JO, a.design, id), JO, mentions, None);
        let file = File {
            name: "log.txt".into(),
            r#type: "text/plain".into(),
            size: bytes.len() as u64,
            sha256: sha,
        };
        let record = MessageFiles::for_message(&raw, vec![file], false)
            .unwrap()
            .signed_with(&key(JO))
            .unwrap();
        jo.send_files(&raw, meta.as_deref(), &record, &[up.id], 1)
            .unwrap();
        record
    };
    let asked = with_file(20, vec![a.build]);
    with_file(21, vec![]);
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let rows = build.mentions(0, 12).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].files.as_deref(), Some(&asked[..]));
    let now = 2;
    let read = build.file_read(a.design, [20; 16], 0, 0, now).unwrap();
    assert_eq!((read.data, read.more), (bytes.clone(), false));
    // The message that did not ask it stays closed, though Build reads the
    // channel's history.
    assert!(denied(build.file_read(a.design, [21; 16], 0, 0, now)));
    // In its history too, only the message that asked it carries its file
    // record; the other one's file metadata stays hidden.
    let seen = build.history(a.design, None, 12).unwrap();
    let records: Vec<bool> = seen.rows.iter().map(|r| r.files.is_some()).collect();
    assert_eq!(records.len(), 2);
    let asked_row = seen
        .rows
        .iter()
        .find(|r| r.files.is_some())
        .expect("the mention's record");
    assert_eq!(asked_row.files.as_deref(), Some(&asked[..]));
    assert_eq!(records.iter().filter(|r| **r).count(), 1);
    // History rows carry each record; a person reads both files.
    let page = jo.history(a.design, None, 12).unwrap();
    assert!(page.rows.iter().all(|r| r.files.is_some()));
    assert!(jo.file_read(a.design, [21; 16], 0, 0, now).is_ok());
}

// ---- Bots asking bots past the old 32 mentions -------------------------------

/// The key of bot `n` that [`Atlas::many_bots`] registers.
fn many_key(n: u16) -> SoftwareKey {
    let mut secret = [0x40; 32];
    secret[..2].copy_from_slice(&n.to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}

/// A signed message of `k` (member `member`) naming `mentions`: the first 32
/// in its annotation (with `bot` for a bot's reply), the rest in its
/// mentions extension.
fn extended(
    a: &Atlas,
    k: &SoftwareKey,
    member: Id,
    id: u8,
    mentions: Vec<Id>,
    bot: Option<Id>,
) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
    let raw = Message {
        group: a.group,
        channel: a.general,
        id: [id; 16],
        member,
        author: k.public_key(),
        created: 1,
        text: format!("Message {id}"),
    }
    .signed(k)
    .unwrap();
    let (head, rest) = wire::mentions::split(mentions);
    let meta = Meta::for_message(&raw, head, bot)
        .unwrap()
        .signed_with(k)
        .unwrap();
    let extension = (!rest.is_empty()).then(|| {
        wire::mentions::Mentions::for_message(&raw, &meta, rest)
            .unwrap()
            .signed_with(k)
            .unwrap()
    });
    (raw, meta, extension)
}

#[test]
fn a_bots_reply_naming_more_than_32_bots_starts_each_once_across_both_records() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    let mut others: Vec<(Id, SoftwareKey)> = (0..40u16)
        .map(|n| {
            let k = many_key(n);
            (Id::default(), k)
        })
        .collect();
    a.many_bots(40);
    for (n, (id, k)) in others.iter_mut().enumerate() {
        *id = a
            .store
            .bot(&proof(a.group, k, Login::Bot))
            .unwrap()
            .identity()
            .unwrap()
            .bot;
        a.grant(*id, 100 + n as u8);
    }
    others.sort_by_key(|(id, _)| *id);
    let ids: Vec<Id> = others.iter().map(|(id, _)| *id).collect();
    // Jo asks Build and the 32 lowest of the others: one of them is named
    // only in the extension of Jo's message.
    let mut root = vec![a.build];
    root.extend_from_slice(&ids[..32]);
    let (raw, meta, ext) = extended(&a, &key(JO), a.jo, 1, root, None);
    assert!(ext.is_some());
    a.person(JO)
        .send_extended(&raw, Some(&meta), ext.as_deref(), 1)
        .unwrap();
    // Build names everyone, itself too: 42 bots across both records. The
    // eight highest others are in its extension.
    let mut all = ids.clone();
    all.extend([a.notes, a.build]);
    let (raw, meta, ext) = extended(&a, &key(BUILD), a.jo, 2, all.clone(), Some(a.build));
    let (_, rest) = wire::mentions::split(all.clone());
    assert!(ids[32..].iter().all(|b| rest.contains(b)));
    let build = a.bot(BUILD);
    build
        .send_extended(&raw, &meta, ext.as_deref(), Some([1; 16]), None, None, 1)
        .unwrap();
    let bots_rows = |k: &SoftwareKey| -> Vec<(u64, Option<Id>, bool)> {
        a.store
            .bot(&proof(a.group, k, Login::Bot))
            .unwrap()
            .mentions_with(0, 12, true)
            .unwrap()
            .iter()
            .filter(|m| m.ask.is_some())
            .map(|m| {
                let root = m
                    .ask
                    .as_ref()
                    .map(|x| Message::verify(&x.root).unwrap().0.id);
                (m.cursor, root, m.allowed)
            })
            .collect()
    };
    // Named by Jo's message, in either record: never again by Build.
    for (_, k) in &others[..32] {
        assert!(bots_rows(k).is_empty());
    }
    // The rest, named only in Build's extension, start once, under Jo's.
    for (_, k) in &others[32..] {
        let rows = bots_rows(k);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, Some([1; 16]));
        assert!(rows[0].2);
    }
    assert_eq!(a.asks(NOTES).len(), 1);
    // Notes names them all again, and Build: nothing new for anyone.
    let (raw, meta, ext) = extended(&a, &key(NOTES), a.jo, 3, all.clone(), Some(a.notes));
    a.bot(NOTES)
        .send_extended(&raw, &meta, ext.as_deref(), Some([2; 16]), None, None, 1)
        .unwrap();
    for (_, k) in &others[32..] {
        assert_eq!(bots_rows(k).len(), 1);
    }
    assert_eq!(a.asks(BUILD), [(1, None, true)]);
    // A right revoked for one named only in the extension stops its answer;
    // another one's commits.
    let (t, tk) = &others[32];
    a.by(MINA, 90, a.right(*t, false, vec![], vec![])).unwrap();
    assert!(!bots_rows(tk)[0].2);
    let answer = |k: &SoftwareKey, bot: Id, id: u8| {
        let (raw, meta, _) = extended(&a, k, a.jo, id, vec![], Some(bot));
        a.store
            .bot(&proof(a.group, k, Login::Bot))
            .unwrap()
            .send(&raw, &meta, Some([2; 16]), 1)
    };
    assert!(denied(answer(tk, *t, 4)));
    let (u, uk) = &others[33];
    answer(uk, *u, 5).unwrap();
}

// ---- Guarded sends (`guarded-send-v1`) ---------------------------------------

/// A reply checked against Design's readers at one revision commits only at
/// that revision. Someone added to the channel between the check and the
/// commit gets nothing: the reply is `stale_revision` and nothing is kept.
#[test]
fn a_guarded_reply_commits_only_at_the_revision_its_readers_were_checked() {
    let a = atlas();
    let build = a.bot(BUILD);
    a.grant(a.build, 40);
    a.says(JO, a.design, 1, vec![a.build]).unwrap();
    let checked = a.revision();
    // An ordinary message takes no new revision.
    a.says(MINA, a.design, 2, vec![]).unwrap();
    assert_eq!(a.revision(), checked);
    // Ann joins the Group and Design meanwhile.
    let ann = a
        .by(
            MINA,
            41,
            Admit {
                display: "Ann".into(),
                key: key(12).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    a.by(
        MINA,
        42,
        Update(
            a.design,
            Selection {
                name: "Design".into(),
                members: vec![a.owner, a.jo, ann],
                bots: vec![a.build],
            },
        ),
    )
    .unwrap();
    let now = a.revision();
    assert!(now > checked);
    let (raw, meta) = a.reply(BUILD, a.build, a.design, 3, vec![]);
    let id = Message::verify(&raw).unwrap().0.id;
    let guarded =
        |rev| build.send_guarded(&raw, &meta, None, Some([1; 16]), None, None, Some(rev), 1);
    assert!(matches!(guarded(checked), Err(Policy(Stale))));
    // Nothing is kept and the revision is unchanged, so the same draft can go
    // again once its readers are checked at the new revision.
    assert_eq!(build.sent(id).unwrap(), None);
    assert_eq!(a.revision(), now);
    let ack = guarded(now).unwrap();
    // A repeat of a committed reply is answered from its receipt, whatever
    // the revision it names, and commits nothing new.
    assert_eq!(guarded(checked).unwrap(), ack);
    assert_eq!(a.revision(), now);
}

/// Each change of who reads a channel takes a new revision, so a reply
/// checked before it is refused: a bot added to the channel (its owner reads
/// it), a person joining the Group (they read #general, where Build is not,
/// so this one only makes the sender check again), a person added to the
/// channel and a person removed from it.
#[test]
fn every_change_of_a_channels_readers_ends_a_guarded_reply_checked_before_it() {
    let a = atlas();
    let build = a.bot(BUILD);
    a.grant(a.build, 50);
    a.says(JO, a.design, 1, vec![a.build]).unwrap();
    let (raw, meta) = a.reply(BUILD, a.build, a.design, 3, vec![]);
    let guarded =
        |rev| build.send_guarded(&raw, &meta, None, Some([1; 16]), None, None, Some(rev), 1);
    let design = |members: Vec<Id>, bots: Vec<Id>| {
        Update(
            a.design,
            Selection {
                name: "Design".into(),
                members,
                bots,
            },
        )
    };
    let changed = |op: u8, command: Command| {
        let checked = a.revision();
        let receipt = a.by(MINA, op, command).unwrap();
        assert!(a.revision() > checked);
        assert!(matches!(guarded(checked), Err(Policy(Stale))));
        receipt
    };
    changed(51, design(vec![a.owner, a.jo], vec![a.build, a.notes]));
    let ann = changed(
        52,
        Admit {
            display: "Ann".into(),
            key: key(12).public_key(),
            admin: false,
        },
    )
    .id;
    changed(53, design(vec![a.owner, a.jo, ann], vec![a.build, a.notes]));
    changed(54, design(vec![a.owner, a.jo], vec![a.build, a.notes]));
    guarded(a.revision()).unwrap();
}

/// A person's message checked at one revision, such as a summary of other
/// channels posted as its owner, is refused once Design's readers changed,
/// commits at the new revision, and a repeat is answered from its receipt.
#[test]
fn a_guarded_send_of_a_person_commits_only_at_the_revision_it_names() {
    let a = atlas();
    let checked = a.revision();
    let ann = a
        .by(
            MINA,
            60,
            Admit {
                display: "Ann".into(),
                key: key(12).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    a.by(
        MINA,
        61,
        Update(
            a.design,
            Selection {
                name: "Design".into(),
                members: vec![a.owner, a.jo, ann],
                bots: vec![a.build],
            },
        ),
    )
    .unwrap();
    let now = a.revision();
    let (raw, meta) = a.signed(a.message(JO, a.design, 7), JO, vec![], None);
    let id = Message::verify(&raw).unwrap().0.id;
    let jo = a.person(JO);
    let guarded =
        |rev| jo.send_guarded(&raw, meta.as_deref(), None, None, None, Some(rev), 1);
    assert!(matches!(guarded(checked), Err(Policy(Stale))));
    assert_eq!(jo.sent(id).unwrap(), None);
    assert_eq!(a.revision(), now);
    let ack = guarded(now).unwrap();
    assert_eq!(guarded(checked).unwrap(), ack);
    assert_eq!(a.revision(), now);
}
