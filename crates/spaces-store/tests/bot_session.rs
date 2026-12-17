//! A bot session reads and posts only in its channels, sees only people's
//! mentions of it and loses access as soon as it or its owner is removed.
use spaces_core::{
    wire::{Challenge, Frame, Login, Message, Meta, Proof},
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
    drop((mina, as_jo));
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
    bot.send(&raw, &meta, 1)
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
    a.says(JO, a.design, 1, vec![]).unwrap();
    assert!(denied(notes.history(a.design, None, 12)));
    assert_eq!(build.history(a.design, None, 12).unwrap().rows.len(), 1);
    assert!(denied(post(
        &notes,
        a.reply(NOTES, a.notes, a.design, 2, vec![])
    )));
    post(&build, a.reply(BUILD, a.build, a.design, 3, vec![])).unwrap();
    // A bot signs only as itself, under its owner, and always names itself.
    assert!(denied(post(
        &build,
        a.reply(BUILD, a.notes, a.design, 4, vec![])
    )));
    let forged = Message {
        member: a.owner,
        ..a.message(BUILD, a.design, 5)
    };
    let (raw, meta) = a.signed(forged, BUILD, vec![], Some(a.build));
    assert!(denied(build.send(&raw, &meta.unwrap(), 1)));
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
fn a_bots_mention_of_another_bot_is_not_an_invocation() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    let notes = a
        .store
        .bot(&proof(a.group, &key(NOTES), Login::Bot))
        .unwrap();
    post(&build, a.reply(BUILD, a.build, a.general, 1, vec![a.notes])).unwrap();
    assert_eq!(
        a.person(MINA)
            .history(a.general, None, 12)
            .unwrap()
            .rows
            .len(),
        1
    );
    assert!(notes.mentions(0, 12).unwrap().is_empty());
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
    let reply = a.reply(BUILD, a.build, a.design, 1, vec![]);
    let id = Message::verify(&reply.0).unwrap().0.id;
    assert_eq!(build.sent(id).unwrap(), None);
    let ack = post(&build, reply.clone()).unwrap();
    assert_eq!(build.sent(id).unwrap(), Some(ack.clone()));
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
    assert_eq!(build.sent(id).unwrap(), Some(ack));
    assert!(denied(post(&build, reply)));
}

#[test]
fn clients_from_before_bots_still_read_every_message() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.says(JO, a.general, 1, vec![]).unwrap();
    a.says(JO, a.general, 2, vec![a.build]).unwrap();
    post(&build, a.reply(BUILD, a.build, a.general, 3, vec![a.notes])).unwrap();
    let page = a.person(MINA).history(a.general, None, 12).unwrap();
    assert_eq!(page.rows.len(), 3);
    for row in &page.rows {
        assert!(old_client::old_verify(&row.signed).is_some());
    }
    for m in build.mentions(0, 12).unwrap() {
        assert!(old_client::old_verify(&m.signed).is_some());
    }
}

#[test]
fn retention_can_delete_messages_with_mentions_and_replies() {
    let a = atlas();
    let build = a
        .store
        .bot(&proof(a.group, &key(BUILD), Login::Bot))
        .unwrap();
    a.says(JO, a.general, 1, vec![a.build]).unwrap();
    post(&build, a.reply(BUILD, a.build, a.general, 2, vec![])).unwrap();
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
