//! `long-names-v1` (docs/groups-wire-caps.md, section 5, Names): a
//! connection that did not declare it gets every name within the old limits
//! ([`spaces_core::shortened`]), one that did gets names whole.
use super::*;
use spaces_core::wire::directory::{Bot, ChannelInfo, ChannelSummary, List, Member, Page};
use spaces_core::wire::{bytes, pack, roles::RoleList, Challenge, Fields, Login};
use spaces_core::{rights::MAX_ROLE_NAME, Command, Selection, MAX_LABEL_CHARS};
use spaces_store::Service;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

const ROLE: Id = [70; 16];

struct Fixture {
    _dir: tempfile::TempDir,
    engine: Engine,
    group: Id,
    channel: Id,
    owner: Id,
    /// Names as stored: Group, channel, member, bot, role.
    names: [String; 5],
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Service::open(dir.path()).unwrap();
    let created = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
    let mina = store.session(created.group, &key(1)).unwrap();
    let rev = || mina.view().unwrap().revision;
    let register = Command::RegisterBot {
        name: "Helper".into(),
        key: key(100).public_key(),
    };
    let bot = mina.apply([3; 16], rev(), register).unwrap().id;
    let channel = mina
        .apply(
            [2; 16],
            rev(),
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![created.owner],
                bots: vec![bot],
            }),
        )
        .unwrap()
        .id;
    let role = Command::SaveRole {
        role: ROLE,
        name: "Ops".into(),
        members: vec![created.owner],
    };
    mina.apply([4; 16], rev(), role).unwrap();
    drop(store);
    // Names past the old limits, as a newer writer will save them.
    let names = [
        format!("Atlas {}", "a".repeat(200)),
        format!("Design {}", "d".repeat(300)),
        format!("Mina {}", "\u{1f980}".repeat(150)),
        format!("Helper {}", "h".repeat(130)),
        format!("Ops {}", "o".repeat(80)),
    ];
    let db = rusqlite::Connection::open(
        dir.path()
            .join("spaces")
            .join(hex::encode(created.group))
            .join("space.sqlite"),
    )
    .unwrap();
    db.execute("UPDATE space SET name=?", [&names[0]]).unwrap();
    db.execute(
        "UPDATE channels SET name=? WHERE id=?",
        rusqlite::params![names[1], channel],
    )
    .unwrap();
    db.execute("UPDATE members SET display=?", [&names[2]])
        .unwrap();
    db.execute("UPDATE bots SET name=?", [&names[3]]).unwrap();
    db.execute("UPDATE roles SET name=?", [&names[4]]).unwrap();
    drop(db);
    let engine = Engine {
        backend: Backend::standalone(Service::open(dir.path()).unwrap(), None),
        signing: key(99),
        closed: tokio::sync::broadcast::channel(4).0,
        hooks: Default::default(),
        turns: Default::default(),
        work: Default::default(),
        unbounded: false,
    };
    Fixture {
        _dir: dir,
        engine,
        group: created.group,
        channel,
        owner: created.owner,
        names,
    }
}

fn frame(id: u8, group: Option<Id>, kind: &str, body: Vec<u8>) -> Frame {
    Frame {
        id: [id; 16],
        group,
        kind: kind.into(),
        body,
    }
}

impl Fixture {
    /// Mina signed in, declaring `long-names-v1` when `long`.
    fn connect(&self, long: bool) -> State {
        self.connect_as(long, false)
    }

    /// Mina, or her bot when `bot`, signed in.
    fn connect_as(&self, long: bool, bot: bool) -> State {
        let mut state = State::New;
        let mut names = vec![Text(wire::FEATURE_ROLES.into())];
        if long {
            names.push(Text(wire::FEATURE_LONG_NAMES.into()));
        }
        let hello = pack(vec![
            (1, bytes(&[9; 32])),
            (2, Array(vec![Uint(1)])),
            (3, Array(names)),
        ]);
        let reply = self
            .engine
            .respond(&mut state, frame(1, None, "hello", hello));
        assert_eq!(reply.kind, "challenge");
        let signed = Fields::decode(&reply.body).unwrap().bytes(1).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ch =
            Challenge::verify(&signed, self.engine.signing.public_key(), [9; 32], now).unwrap();
        let body = if bot {
            Login::Bot.body(&ch, Some(self.group), [2; 16], &key(100))
        } else {
            Login::open_body(&ch, self.group, [2; 16], &key(1)).unwrap()
        };
        let reply = self
            .engine
            .respond(&mut state, frame(2, Some(self.group), "auth", body));
        assert_eq!(reply.kind, "ok");
        state
    }

    fn ask(&self, state: &mut State, kind: &str, body: Vec<u8>) -> Fields {
        let reply = self
            .engine
            .respond(state, frame(3, Some(self.group), kind, body));
        assert_eq!(reply.kind, "ok", "{kind}");
        Fields::decode(&reply.body).unwrap()
    }

    /// Every name a connection is sent: Group, channel (list and info),
    /// member, bot, role.
    fn read(&self, long: bool) -> Vec<String> {
        let mut s = self.connect(long);
        let group = self
            .ask(&mut s, "group.info", pack(vec![]))
            .text(1)
            .unwrap();
        let channels = self.ask(&mut s, "channel.list", List::Channels.request(None, 24));
        let channels = Page::<ChannelSummary>::decode(channels, None, 24).unwrap();
        let channel = channels
            .items
            .into_iter()
            .find(|c| c.id == self.channel)
            .unwrap()
            .name;
        let info = self.ask(
            &mut s,
            "channel.info",
            ChannelInfo::request(self.channel, false),
        );
        let info = ChannelInfo::decode(info, self.channel, self.owner, false)
            .unwrap()
            .summary
            .name;
        let members = self.ask(&mut s, "group.roster", List::Members.request(None, 24));
        let member = Page::<Member>::decode(members, None, 24).unwrap().items[0]
            .name
            .clone();
        let bots = self.ask(&mut s, "group.roster", List::Bots.request(None, 24));
        let bot = Page::<Bot>::decode(bots, None, 24).unwrap().items[0]
            .name
            .clone();
        let roles = RoleList::decode(self.ask(&mut s, "role.list", pack(vec![]))).unwrap();
        assert_eq!(info, channel);
        vec![group, channel, member, bot, roles.roles[0].name.clone()]
    }
}

#[test]
fn an_old_reader_gets_names_within_its_limits_and_a_new_one_whole() {
    let f = fixture();
    assert_eq!(f.read(true), f.names);
    let old = f.read(false);
    let limits = [
        MAX_LABEL_CHARS,
        MAX_LABEL_CHARS,
        MAX_LABEL_CHARS,
        MAX_LABEL_CHARS,
        MAX_ROLE_NAME,
    ];
    for ((shown, full), limit) in old.iter().zip(&f.names).zip(limits) {
        assert_eq!(*shown, spaces_core::shortened(full, limit));
        assert!(shown.chars().count() <= limit && shown.ends_with('\u{2026}'));
        // Exactly what today's writer rule, and so an old reader, accepts.
        assert_eq!(spaces_core::label(shown).as_ref(), Ok(shown));
    }
    assert!(spaces_core::rights::role_name(&old[4]).is_ok());
}

#[test]
fn a_bot_reads_channel_names_the_same_way() {
    let f = fixture();
    for long in [true, false] {
        let mut s = f.connect_as(long, true);
        let page = f.ask(&mut s, "channel.list", List::Channels.request(None, 24));
        let names: Vec<String> = Page::<ChannelSummary>::decode(page, None, 24)
            .unwrap()
            .items
            .into_iter()
            .map(|c| c.name)
            .collect();
        let want = if long {
            f.names[1].clone()
        } else {
            spaces_core::shortened(&f.names[1], MAX_LABEL_CHARS)
        };
        assert!(names.contains(&want), "{names:?}");
    }
}
