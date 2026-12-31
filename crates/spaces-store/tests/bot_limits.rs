//! Bot limits (`bot.limits.set`): a bot's owner decides which bots its
//! replies may start. A reply naming a bot outside the limit still posts
//! and starts nothing; the limit as it is now also decides delivery and the
//! asked bot's answer. Only the owner's devices set or read it, it never
//! changes the Group revision, and it goes with its bot or its owner.
use spaces_core::{
    rights::BotLimit,
    wire::{self, Challenge, Frame, Login, Message, Meta, Proof},
    Command::*,
    Error::*,
    Id,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};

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

fn denied<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(Policy(Denied)))
}

fn sorted(ids: &[Id]) -> Vec<Id> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids
}

fn limit(bot: Id, may_ask: &[Id]) -> BotLimit {
    BotLimit {
        bot,
        may_ask: sorted(may_ask),
    }
}

const MINA: u8 = 1;
const JO: u8 = 2;
const BUILD: u8 = 10;
const NOTES: u8 = 11;
const CALC: u8 = 12;
/// The clock bot limits sets are signed and applied at.
const AT: u64 = 1_000_000;

/// Atlas: Mina (owner) and Jo; Jo's bots Build and Notes.
struct Atlas {
    root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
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
    Atlas {
        root,
        store,
        group: g.group,
        general: g.general,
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
    fn bot(&self, n: u8) -> spaces_store::BotSession<'_> {
        self.store
            .bot(&proof(self.group, &key(n), Login::Bot))
            .unwrap()
    }
    fn revision(&self) -> u64 {
        self.person(MINA).view().unwrap().revision
    }
    fn by(
        &self,
        n: u8,
        op: u8,
        command: spaces_core::Command,
    ) -> spaces_store::Result<spaces_store::Receipt> {
        self.person(n).apply([op; 16], self.revision(), command)
    }
    /// Mina lets everyone ask `bot`.
    fn grant(&self, bot: Id, op: u8) {
        let right = spaces_core::rights::AnswerRight {
            everyone: true,
            roles: vec![],
            people: vec![],
        };
        self.by(MINA, op, SetAnswerRight { bot, right }).unwrap();
    }
    /// Mina's own bot Calc.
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
    /// `count` more bots of Jo's, keyed by [`many_key`].
    fn many_bots(&self, count: u16) -> Vec<Id> {
        let jo = self.person(JO);
        (0..count)
            .map(|n| {
                let mut op = [0x70; 16];
                op[..2].copy_from_slice(&n.to_be_bytes());
                let bot = RegisterBot {
                    name: format!("Bot {n}"),
                    key: many_key(n).public_key(),
                };
                jo.apply(op, self.revision(), bot).unwrap().id
            })
            .collect()
    }
    /// Message `id` by key `n` as `member`, naming `mentions` (all in its
    /// annotation), and `bot` for a bot's reply.
    fn signed(
        &self,
        n: u8,
        member: Id,
        id: u8,
        mentions: &[Id],
        bot: Option<Id>,
    ) -> (Vec<u8>, Vec<u8>) {
        let raw = Message {
            group: self.group,
            channel: self.general,
            id: [id; 16],
            member,
            author: key(n).public_key(),
            created: 1,
            text: format!("Message {id}"),
        }
        .signed(&key(n))
        .unwrap();
        let meta = Meta::for_message(&raw, sorted(mentions), bot)
            .unwrap()
            .signed_with(&key(n))
            .unwrap();
        (raw, meta)
    }
    /// Jo's message `id` in General mentioning these bots.
    fn says(&self, id: u8, mentions: &[Id]) {
        let (raw, meta) = self.signed(JO, self.jo, id, mentions, None);
        self.person(JO)
            .send_with(&raw, Some(meta.as_slice()), 1)
            .unwrap();
    }
    /// Bot key `n` (Jo's bot `bot`) answers message `to` as message `id`,
    /// naming these bots.
    fn ask(
        &self,
        n: u8,
        bot: Id,
        id: u8,
        to: u8,
        mentions: &[Id],
    ) -> spaces_store::Result<spaces_store::Ack> {
        let (raw, meta) = self.signed(n, self.jo, id, mentions, Some(bot));
        self.bot(n).send(&raw, &meta, Some([to; 16]), 1)
    }
    /// What bot key `n` reads with bots' mentions: each message's first ID
    /// byte, and for a bot's mention its calling bot and root.
    #[allow(clippy::type_complexity)]
    fn asks(&self, n: u8) -> Vec<(u8, Option<(Id, Id)>)> {
        self.bot(n)
            .mentions_with(0, 12, true)
            .unwrap()
            .iter()
            .map(|m| {
                let id = Message::verify(&m.signed).unwrap().0.id[0];
                let ask = m.ask.as_ref().map(|k| {
                    let root = Message::verify(&k.root).unwrap().0;
                    (k.caller, root.id)
                });
                (id, ask)
            })
            .collect()
    }
    /// The bots message `id`'s signed annotation names.
    fn named(&self, id: u8) -> Vec<Id> {
        let rows = self
            .person(MINA)
            .history(self.general, None, 12)
            .unwrap()
            .rows;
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
    /// The signed `bot.limits.set` of device `n` (member `member`) under
    /// operation `op`, at the owner's limits version `expected`.
    fn limits_record(
        &self,
        n: u8,
        member: Id,
        op: u8,
        expected: u64,
        limits: &[(Id, Vec<Id>)],
    ) -> Vec<u8> {
        wire::Mutation {
            op: [op; 16],
            revision: Some(self.revision()),
            action: wire::Action::SetBotLimits {
                expected,
                limits: limits.iter().map(|(b, may)| limit(*b, may)).collect(),
            },
        }
        .signed(&key(n), Some(self.group), Some(member), AT + 60_000)
    }
    /// [`Self::limits_record`], applied: the owner's limits version after it.
    fn set_limits(
        &self,
        n: u8,
        member: Id,
        op: u8,
        expected: u64,
        limits: &[(Id, Vec<Id>)],
    ) -> spaces_store::Result<u64> {
        let signed = self.limits_record(n, member, op, expected, limits);
        self.person(n)
            .apply_signed(&signed, AT)
            .map(|(receipt, _)| receipt.revision)
    }
    /// The limits device `n` reads: its member's own bots only.
    fn limits(&self, n: u8) -> (u64, Vec<BotLimit>) {
        self.person(n).bot_limits().unwrap()
    }
}

fn many_key(n: u16) -> SoftwareKey {
    let mut secret = [0x40; 32];
    secret[..2].copy_from_slice(&n.to_be_bytes());
    SoftwareKey::from_secret_bytes(&secret).unwrap()
}

#[test]
fn a_reply_naming_a_bot_outside_its_limit_posts_but_starts_nothing() {
    let a = atlas();
    let calc = a.calc(40);
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.grant(calc, 32);
    // No limit: Build's reply starts Notes, as before.
    a.says(1, &[a.build]);
    a.ask(BUILD, a.build, 2, 1, &[a.notes]).unwrap();
    assert_eq!(a.asks(NOTES), [(2, Some((a.build, [1; 16])))]);
    // Jo lets Build start Calc only. The Group revision stays.
    let revision = a.revision();
    assert_eq!(
        a.set_limits(JO, a.jo, 50, 0, &[(a.build, vec![calc])])
            .unwrap(),
        1
    );
    assert_eq!(a.revision(), revision);
    a.says(3, &[a.build]);
    a.ask(BUILD, a.build, 4, 3, &[a.notes, calc]).unwrap();
    // The reply posted naming both; only Calc started.
    assert_eq!(a.named(4), sorted(&[a.notes, calc]));
    assert_eq!(a.asks(CALC), [(4, Some((a.build, [3; 16])))]);
    // Notes's earlier row, from Build, is not delivered any more either.
    assert!(a.asks(NOTES).is_empty());
    // People's mentions are never limited, and Notes, with no limit of its
    // own, still starts Calc.
    a.says(5, &[a.notes]);
    assert_eq!(a.asks(NOTES), [(5, None)]);
    a.ask(NOTES, a.notes, 6, 5, &[calc]).unwrap();
    assert_eq!(a.asks(CALC).len(), 2);
}

#[test]
fn an_empty_limit_starts_no_bot() {
    let a = atlas();
    let calc = a.calc(40);
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.grant(calc, 32);
    assert_eq!(
        a.set_limits(JO, a.jo, 50, 0, &[(a.build, vec![])]).unwrap(),
        1
    );
    a.says(1, &[a.build]);
    a.ask(BUILD, a.build, 2, 1, &[a.notes, calc]).unwrap();
    assert!(a.asks(NOTES).is_empty());
    assert!(a.asks(CALC).is_empty());
    assert_eq!(a.named(2), sorted(&[a.notes, calc]));
    assert_eq!(a.limits(JO), (1, vec![limit(a.build, &[])]));
}

/// The rest of a reply's mentions past the first 32 go in its mentions
/// extension; a limit holds there as in the annotation.
#[test]
fn a_limit_holds_for_bots_named_only_in_the_mentions_extension() {
    let a = atlas();
    a.grant(a.build, 30);
    a.many_bots(40);
    let mut others: Vec<(Id, SoftwareKey)> = (0..40u16)
        .map(|n| {
            let k = many_key(n);
            let id = a
                .store
                .bot(&proof(a.group, &k, Login::Bot))
                .unwrap()
                .identity()
                .unwrap()
                .bot;
            (id, k)
        })
        .collect();
    others.sort_by_key(|(id, _)| *id);
    let ids: Vec<Id> = others.iter().map(|(id, _)| *id).collect();
    let (head, rest) = wire::mentions::split(ids.clone());
    assert!(!rest.is_empty());
    // Build may start one bot of its annotation and one of its extension.
    let (in_head, in_rest) = (head[0], rest[0]);
    a.set_limits(JO, a.jo, 50, 0, &[(a.build, vec![in_head, in_rest])])
        .unwrap();
    a.says(1, &[a.build]);
    let raw = Message {
        group: a.group,
        channel: a.general,
        id: [2; 16],
        member: a.jo,
        author: key(BUILD).public_key(),
        created: 1,
        text: "Message 2".into(),
    }
    .signed(&key(BUILD))
    .unwrap();
    let meta = Meta::for_message(&raw, head, Some(a.build))
        .unwrap()
        .signed_with(&key(BUILD))
        .unwrap();
    let ext = wire::mentions::Mentions::for_message(&raw, &meta, rest)
        .unwrap()
        .signed_with(&key(BUILD))
        .unwrap();
    a.bot(BUILD)
        .send_extended(
            &raw,
            &meta,
            Some(ext.as_slice()),
            Some([1; 16]),
            None,
            None,
            1,
        )
        .unwrap();
    for (id, k) in &others {
        let rows = a
            .store
            .bot(&proof(a.group, k, Login::Bot))
            .unwrap()
            .mentions_with(0, 12, true)
            .unwrap();
        let started = *id == in_head || *id == in_rest;
        assert_eq!(rows.len(), usize::from(started), "{}", hex::encode(id));
    }
}

#[test]
fn narrowing_a_limit_stops_a_waiting_mention_and_widening_it_brings_it_back() {
    let a = atlas();
    a.grant(a.build, 30);
    a.grant(a.notes, 31);
    a.says(1, &[a.build]);
    a.ask(BUILD, a.build, 2, 1, &[a.notes]).unwrap();
    assert_eq!(a.asks(NOTES).len(), 1);
    // While Notes's mention waits, Jo takes Notes out of Build's limit: the
    // row is no longer delivered and an answer to it is refused.
    a.set_limits(JO, a.jo, 50, 0, &[(a.build, vec![])]).unwrap();
    assert!(a.asks(NOTES).is_empty());
    assert!(denied(a.ask(NOTES, a.notes, 3, 2, &[])));
    // Put back, the same mention is delivered and answered.
    a.set_limits(JO, a.jo, 51, 1, &[(a.build, vec![a.notes])])
        .unwrap();
    assert_eq!(a.asks(NOTES), [(2, Some((a.build, [1; 16])))]);
    a.ask(NOTES, a.notes, 3, 2, &[]).unwrap();
}

#[test]
fn only_the_bots_owner_sets_or_reads_its_limit() {
    let a = atlas();
    let calc = a.calc(40);
    // Mina owns the Group, but Build is Jo's: denied, whether or not Build
    // has a limit, and alongside one of her own bots too.
    assert!(denied(a.set_limits(
        MINA,
        a.owner,
        50,
        0,
        &[(a.build, vec![])]
    )));
    assert!(denied(a.set_limits(
        MINA,
        a.owner,
        51,
        0,
        &[(calc, vec![]), (a.build, vec![])]
    )));
    a.set_limits(JO, a.jo, 52, 0, &[(a.build, vec![a.notes])])
        .unwrap();
    assert!(denied(a.set_limits(
        MINA,
        a.owner,
        53,
        0,
        &[(a.build, vec![])]
    )));
    // Each owner reads only their own bots' limits, at their own version.
    assert_eq!(a.limits(MINA), (0, vec![]));
    assert_eq!(a.limits(JO), (1, vec![limit(a.build, &[a.notes])]));
    // A limit may name another owner's bot.
    assert_eq!(
        a.set_limits(MINA, a.owner, 54, 0, &[(calc, vec![a.build])])
            .unwrap(),
        1
    );
    assert_eq!(a.limits(MINA), (1, vec![limit(calc, &[a.build])]));
    assert_eq!(a.limits(JO).0, 1);
    // A bot key neither reads nor sets limits, its own included.
    let build = a.store.session(a.group, &key(BUILD)).unwrap();
    assert!(denied(build.bot_limits()));
    let signed = a.limits_record(BUILD, a.jo, 55, 1, &[(a.build, vec![])]);
    assert!(denied(build.apply_signed(&signed, AT)));
    assert_eq!(a.limits(JO), (1, vec![limit(a.build, &[a.notes])]));
}

#[test]
fn a_set_checks_the_owners_version_and_answers_a_retry_from_its_receipt() {
    let a = atlas();
    let calc = a.calc(40);
    // A stale version is refused and changes nothing.
    assert!(matches!(
        a.set_limits(JO, a.jo, 50, 3, &[(a.build, vec![])]),
        Err(Policy(Stale))
    ));
    assert_eq!(a.limits(JO), (0, vec![]));
    let first = a.limits_record(JO, a.jo, 51, 0, &[(a.build, vec![calc])]);
    let jo = a.person(JO);
    assert_eq!(jo.apply_signed(&first, AT).unwrap().0.revision, 1);
    // A set naming only Notes leaves Build's limit as it was.
    assert_eq!(
        a.set_limits(JO, a.jo, 52, 1, &[(a.notes, vec![a.build])])
            .unwrap(),
        2
    );
    let mut both = vec![limit(a.build, &[calc]), limit(a.notes, &[a.build])];
    both.sort_by_key(|l| l.bot);
    assert_eq!(a.limits(JO), (2, both));
    // The first set's answer was lost: resent, and read by status, it
    // answers its own version, not the current one.
    assert_eq!(jo.apply_signed(&first, AT).unwrap().0.revision, 1);
    let remote = a
        .store
        .remote(&proof(a.group, &key(JO), Login::Open))
        .unwrap();
    assert_eq!(remote.command_status(&first).unwrap().0.revision, 1);
    // The same operation with other content conflicts.
    assert!(matches!(
        a.set_limits(JO, a.jo, 51, 2, &[(a.build, vec![])]),
        Err(Policy(Conflict))
    ));
    // Content already saved keeps the version.
    assert_eq!(
        a.set_limits(JO, a.jo, 53, 2, &[(a.build, vec![calc])])
            .unwrap(),
        2
    );
    // A status for an operation never used finds nothing.
    let unused = a.limits_record(JO, a.jo, 54, 2, &[(a.build, vec![])]);
    assert!(denied(remote.command_status(&unused)));
}

#[test]
fn a_limit_lists_any_bot_the_group_knows_and_a_set_names_at_most_64() {
    let a = atlas();
    let calc = a.calc(40);
    // A removed bot may be listed (it starts nothing while it is gone)...
    a.by(MINA, 41, RemoveBot(calc)).unwrap();
    assert_eq!(
        a.set_limits(JO, a.jo, 50, 0, &[(a.build, vec![calc])])
            .unwrap(),
        1
    );
    // ...but never an ID that was not a bot here.
    assert!(matches!(
        a.set_limits(JO, a.jo, 51, 1, &[(a.build, vec![[0x99; 16]])]),
        Err(spaces_store::Error::Request)
    ));
    // A removed bot of one's own takes no limit of its own.
    let spare = a
        .by(
            JO,
            42,
            RegisterBot {
                name: "Spare".into(),
                key: key(CALC + 1).public_key(),
            },
        )
        .unwrap()
        .id;
    a.by(JO, 43, RemoveBot(spare)).unwrap();
    assert!(denied(a.set_limits(JO, a.jo, 52, 1, &[(spare, vec![])])));
    // A limit lists any number of bots; a set names at most 64 limits.
    let many = sorted(&a.many_bots(65));
    let wide = a.set_limits(JO, a.jo, 53, 1, &[(a.build, many.clone())]);
    assert_eq!(wide.unwrap(), 2);
    assert_eq!(a.limits(JO).1[0].may_ask.len(), 65);
    let limits: Vec<(Id, Vec<Id>)> = many.iter().map(|b| (*b, vec![])).collect();
    assert!(matches!(
        a.set_limits(JO, a.jo, 54, 2, &limits),
        Err(Policy(Limit))
    ));
    assert_eq!(a.set_limits(JO, a.jo, 55, 2, &limits[..64]).unwrap(), 3);
}

#[test]
fn bot_limits_and_mutes_and_group_commands_share_one_operation_id_space() {
    let a = atlas();
    let signed = |op: u8, action: wire::Action| {
        wire::Mutation {
            op: [op; 16],
            revision: Some(a.revision()),
            action,
        }
        .signed(&key(JO), Some(a.group), Some(a.jo), AT + 60_000)
    };
    let mute = || wire::Action::Mute {
        channel: a.general,
        muted: true,
    };
    let jo = a.person(JO);
    jo.apply_signed(&signed(60, mute()), AT).unwrap();
    assert!(matches!(
        a.set_limits(JO, a.jo, 60, 0, &[(a.build, vec![])]),
        Err(Policy(Conflict))
    ));
    a.set_limits(JO, a.jo, 61, 0, &[(a.build, vec![])]).unwrap();
    assert!(matches!(
        jo.apply_signed(&signed(61, mute()), AT),
        Err(Policy(Conflict))
    ));
    let leave = wire::Action::RemoveMember(a.jo);
    assert!(matches!(
        jo.apply_signed(&signed(61, leave), AT),
        Err(Policy(Conflict))
    ));
    // A Group command's operation ID is taken for a limits set too.
    let calc = a.calc(40);
    let rename = wire::Mutation {
        op: [62; 16],
        revision: Some(a.revision()),
        action: wire::Action::Rename("Atlas 2".into()),
    }
    .signed(&key(MINA), Some(a.group), Some(a.owner), AT + 60_000);
    a.person(MINA).apply_signed(&rename, AT).unwrap();
    assert!(matches!(
        a.set_limits(MINA, a.owner, 62, 0, &[(calc, vec![])]),
        Err(Policy(Conflict))
    ));
}

/// A Group file that already has mute receipts and tombstones (whose
/// `retired_ops` takes only `channel.mute`) takes bot limits beside them.
#[test]
fn a_file_with_mute_tombstones_takes_bot_limits_beside_them() {
    let a = atlas();
    let mute = |op: u8| {
        wire::Mutation {
            op: [op; 16],
            revision: Some(a.revision()),
            action: wire::Action::Mute {
                channel: a.general,
                muted: true,
            },
        }
        .signed(&key(JO), Some(a.group), Some(a.jo), AT + 60_000)
    };
    a.person(JO).apply_signed(&mute(70), AT).unwrap();
    a.file()
        .execute(
            "INSERT INTO retired_ops VALUES(?,?,'channel.mute')",
            rusqlite::params![key(JO).public_key().as_bytes().as_slice(), [71u8; 16]],
        )
        .unwrap();
    assert_eq!(
        a.set_limits(JO, a.jo, 72, 0, &[(a.build, vec![])]).unwrap(),
        1
    );
    // Both mute namespaces still hold their IDs for a limits set.
    for op in [70, 71] {
        assert!(matches!(
            a.set_limits(JO, a.jo, op, 1, &[(a.build, vec![])]),
            Err(Policy(Conflict))
        ));
    }
}

#[test]
fn a_limit_goes_with_its_bot_or_its_owner_and_survives_a_restart() {
    let a = atlas();
    let calc = a.calc(40);
    a.set_limits(JO, a.jo, 50, 0, &[(a.build, vec![calc]), (a.notes, vec![])])
        .unwrap();
    a.set_limits(MINA, a.owner, 51, 0, &[(calc, vec![a.build])])
        .unwrap();
    // Removing Build drops its limit and raises Jo's version, so a reader
    // holding version 1 sees the change; Calc's limit keeps naming Build,
    // which starts nothing, and Mina's version stays.
    a.by(JO, 52, RemoveBot(a.build)).unwrap();
    assert_eq!(a.limits(JO), (2, vec![limit(a.notes, &[])]));
    assert_eq!(a.limits(MINA), (1, vec![limit(calc, &[a.build])]));
    // Jo is removed: Notes's limit and Jo's limits receipts go too.
    a.by(MINA, 53, RemoveMember(a.jo)).unwrap();
    let count =
        |sql: &str, arg: &[u8]| -> i64 { a.file().query_row(sql, [arg], |r| r.get(0)).unwrap() };
    let owned = "SELECT count(*) FROM bot_limits l JOIN bots b ON b.id=l.bot WHERE b.owner=?";
    assert_eq!(count(owned, &a.jo), 0);
    let receipts = "SELECT count(*) FROM bot_limit_receipts WHERE actor=?";
    assert_eq!(count(receipts, key(JO).public_key().as_bytes()), 0);
    assert_eq!(count(receipts, key(MINA).public_key().as_bytes()), 1);
    // Jo's version is kept and went up again, never back to a used number.
    let versions = "SELECT version FROM bot_limit_versions WHERE owner=?";
    assert_eq!(count(versions, &a.jo), 3);
    // Reopened, the store keeps the rest and enforces it.
    let Atlas {
        root, store, group, ..
    } = a;
    drop(store);
    let store = Service::open(root.path()).unwrap();
    let (version, limits) = store
        .session(group, &key(MINA))
        .unwrap()
        .bot_limits()
        .unwrap();
    assert_eq!((version, limits), (1, vec![limit(calc, &[a.build])]));
}

const PHONE: u8 = 30;
const HELPER: u8 = 31;

/// Jo's second device, key `n`, approved from Jo's first.
fn add_device(a: &Atlas, n: u8) -> Id {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let login = Login::AddDevice { member: a.jo };
    let frame = Frame {
        kind: login.request_kind().into(),
        id: [9; 16],
        group: Some(a.group),
        body: login.body(&challenge, Some(a.group), [9; 16], &key(n)),
    };
    let proof = Proof::verify(&frame, challenge, 10).unwrap();
    let req = a.store.request_device(&proof, 10).unwrap();
    a.by(
        JO,
        40 + n,
        ApproveDevice {
            id: req.id,
            applicant: key(n).public_key(),
            now: 10,
        },
    )
    .unwrap()
    .id
}

/// A bot disabled with its runner device keeps its limit row, which still
/// applies should it run again, but is no longer listed, and its owner can
/// no longer set it.
#[test]
fn a_bot_disabled_with_its_runner_device_is_not_listed_and_takes_no_set() {
    let a = atlas();
    let phone = add_device(&a, PHONE);
    let helper = a
        .by(
            PHONE,
            60,
            RegisterBot {
                name: "Helper".into(),
                key: key(HELPER).public_key(),
            },
        )
        .unwrap()
        .id;
    a.set_limits(
        JO,
        a.jo,
        61,
        0,
        &[(helper, vec![a.notes]), (a.build, vec![])],
    )
    .unwrap();
    assert_eq!(a.limits(JO).1.len(), 2);
    // Revoking the phone disables Helper, which it ran.
    a.by(JO, 62, RevokeDevice(phone)).unwrap();
    assert_eq!(a.limits(JO).1, vec![limit(a.build, &[])]);
    let kept: i64 = a
        .file()
        .query_row(
            "SELECT count(*) FROM bot_limits WHERE bot=?",
            [helper],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, 1);
    assert!(denied(a.set_limits(JO, a.jo, 63, 1, &[(helper, vec![])])));
}

/// Past 64 receipts on one device and the replay window, the oldest limits
/// set's receipt is pruned to a tombstone. Its operation ID stays taken: a
/// limits set (even the same one) and a mute under it are refused.
#[test]
fn a_pruned_limits_receipt_keeps_its_operation_id_taken() {
    let a = atlas();
    let sign = |op: Id, action: wire::Action, now: u64| {
        wire::Mutation {
            op,
            revision: Some(a.revision()),
            action,
        }
        .signed(&key(JO), Some(a.group), Some(a.jo), now + 60_000)
    };
    let set = |expected: u64, may_ask: Vec<Id>| wire::Action::SetBotLimits {
        expected,
        limits: vec![limit(a.build, &may_ask)],
    };
    let jo = a.person(JO);
    let reused = [0xaa; 16];
    jo.apply_signed(&sign(reused, set(0, vec![a.notes]), AT), AT)
        .unwrap();
    // More than ten minutes later, 64 newer sets, each a change, push its
    // receipt out.
    let later = AT + 11 * 60_000;
    for n in 0..64u8 {
        let mut op = [0xbb; 16];
        op[0] = n;
        let may_ask = if n % 2 == 0 { vec![] } else { vec![a.notes] };
        jo.apply_signed(&sign(op, set(u64::from(n) + 1, may_ask), later), later)
            .unwrap();
    }
    assert_eq!(a.limits(JO).0, 65);
    let count = |sql: &str| -> i64 {
        let jo_key = key(JO).public_key();
        a.file()
            .query_row(sql, [jo_key.as_bytes().as_slice()], |r| r.get(0))
            .unwrap()
    };
    let kept = "SELECT count(*) FROM bot_limit_receipts WHERE actor=?";
    assert_eq!(count(kept), 64);
    let retired = "SELECT count(*) FROM bot_limit_retired WHERE actor=?";
    assert_eq!(count(retired), 1);
    assert!(matches!(
        jo.apply_signed(&sign(reused, set(0, vec![a.notes]), later), later),
        Err(Policy(Conflict))
    ));
    let mute = wire::Action::Mute {
        channel: a.general,
        muted: true,
    };
    assert!(matches!(
        jo.apply_signed(&sign(reused, mute, later), later),
        Err(Policy(Conflict))
    ));
    assert_eq!(a.limits(JO).0, 65);
}
