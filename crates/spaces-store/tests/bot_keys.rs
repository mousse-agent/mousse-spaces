//! `bot.bind` and `bot.keys`: only the bot's owner, from its runner device,
//! binds an enabled bot's registered key; readers get a binding only while
//! the bot is live, its runner unchanged and unrevoked.
use spaces_core::wire::bot_keys::{accept, sign_binding, BotKey};
use spaces_core::{
    wire::{Challenge, Frame, Login, Proof},
    Command::*,
    Error::*,
    Id,
};
use spaces_store::{BoundBot, Error as StoreError, Service, SoftwareKey};

fn key(b: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
}

const MINA: u8 = 1;
const JO: u8 = 2;
const JO_SECOND: u8 = 3;
const BUILD: u8 = 10;
const WAITING: u8 = 11;

struct Atlas {
    _root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    jo: Id,
    build: Id,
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
    let build = store
        .session(g.group, &key(JO))
        .unwrap()
        .apply(
            [3; 16],
            2,
            RegisterBot {
                name: "Build".into(),
                key: key(BUILD).public_key(),
            },
        )
        .unwrap()
        .id;
    Atlas {
        _root: root,
        store,
        group: g.group,
        general: g.general,
        jo,
        build,
    }
}

fn denied<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(StoreError::Policy(Denied)))
}

impl Atlas {
    fn person(&self, n: u8) -> spaces_store::Session<'_> {
        self.store.session(self.group, &key(n)).unwrap()
    }
    fn revision(&self) -> u64 {
        self.person(MINA).view().unwrap().revision
    }
    fn proof(&self, signer: u8, owner: Id, bot: Id, bot_key: u8) -> Vec<u8> {
        sign_binding(
            &key(signer),
            self.group,
            owner,
            bot,
            key(bot_key).public_key(),
        )
        .unwrap()
    }
    fn read(&self, n: u8, bots: &[Id]) -> Vec<BoundBot> {
        self.person(n).bot_keys(self.general, bots).unwrap()
    }
    /// What a reader keeps from Mina's read, with Jo's devices vouched.
    fn accepted(&self, bot: Id, devices: &[u8]) -> Vec<(Id, spaces_core::PublicKey)> {
        let entries: Vec<BotKey> = self
            .read(MINA, &[bot])
            .into_iter()
            .map(|b| BotKey {
                bot: b.bot,
                owner: b.owner,
                key: b.key,
                runner: b.runner,
                proof: b.proof,
            })
            .collect();
        let devices: Vec<_> = devices
            .iter()
            .map(|n| (self.jo, key(*n).public_key()))
            .collect();
        accept(self.group, &[bot], &entries, &[(bot, self.jo)], &devices)
    }
    fn add_device(&self, n: u8) -> Id {
        let challenge = Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 60_000,
        };
        let login = Login::AddDevice { member: self.jo };
        let frame = Frame {
            kind: login.request_kind().into(),
            id: [9; 16],
            group: Some(self.group),
            body: login.body(&challenge, Some(self.group), [9; 16], &key(n)),
        };
        let proof = Proof::verify(&frame, challenge, 10).unwrap();
        let req = self.store.request_device(&proof, 10).unwrap();
        self.person(JO)
            .apply(
                [40 + n; 16],
                self.revision(),
                ApproveDevice {
                    id: req.id,
                    applicant: key(n).public_key(),
                    now: 10,
                },
            )
            .unwrap()
            .id
    }
}

#[test]
fn the_runner_binds_and_another_member_reads_and_accepts() {
    let a = atlas();
    assert!(a.read(MINA, &[a.build]).is_empty(), "no binding yet");
    a.person(JO)
        .bot_bind(a.build, &a.proof(JO, a.jo, a.build, BUILD))
        .unwrap();
    let read = a.read(MINA, &[a.build]);
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].owner, a.jo);
    assert_eq!(read[0].key, key(BUILD).public_key());
    assert_eq!(read[0].runner, key(JO).public_key());
    assert_eq!(
        a.accepted(a.build, &[JO]),
        vec![(a.build, key(BUILD).public_key())]
    );
    // Binding again (a restart's catch-up) is idempotent.
    a.person(JO)
        .bot_bind(a.build, &a.proof(JO, a.jo, a.build, BUILD))
        .unwrap();
    assert_eq!(a.read(MINA, &[a.build]), read);
}

#[test]
fn a_moderator_cannot_bind_someone_elses_bot() {
    let a = atlas();
    // Mina (the Group's owner) signs a binding naming Jo, or herself.
    let mina = a.person(MINA);
    let me = mina.view().unwrap().people.unwrap().me;
    assert!(denied(
        mina.bot_bind(a.build, &a.proof(MINA, a.jo, a.build, BUILD))
    ));
    assert!(denied(
        mina.bot_bind(a.build, &a.proof(MINA, me, a.build, BUILD))
    ));
    assert!(a.read(JO, &[a.build]).is_empty());
}

#[test]
fn a_wrong_group_bot_key_or_signer_is_refused() {
    let a = atlas();
    let jo = a.person(JO);
    // Another bot key than the registered one.
    assert!(denied(
        jo.bot_bind(a.build, &a.proof(JO, a.jo, a.build, WAITING))
    ));
    // A proof for another bot ID, sent for this one.
    assert!(denied(
        jo.bot_bind(a.build, &a.proof(JO, a.jo, [7; 16], BUILD))
    ));
    // Another Group.
    let elsewhere =
        sign_binding(&key(JO), [8; 16], a.jo, a.build, key(BUILD).public_key()).unwrap();
    assert!(denied(jo.bot_bind(a.build, &elsewhere)));
    // Signed by a key other than the caller's device.
    assert!(denied(
        jo.bot_bind(a.build, &a.proof(JO_SECOND, a.jo, a.build, BUILD))
    ));
    // Altered.
    let mut altered = a.proof(JO, a.jo, a.build, BUILD);
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert!(denied(jo.bot_bind(a.build, &altered)));
    // The owner's other device, which is not the runner.
    a.add_device(JO_SECOND);
    assert!(denied(
        a.person(JO_SECOND)
            .bot_bind(a.build, &a.proof(JO_SECOND, a.jo, a.build, BUILD))
    ));
    assert!(a.read(MINA, &[a.build]).is_empty());
}

#[test]
fn a_pending_bot_binds_only_once_its_owner_approves() {
    let a = atlas();
    let mina = a.person(MINA);
    let waiting = mina
        .apply(
            [20; 16],
            a.revision(),
            RegisterBotFor {
                name: "Waiting".into(),
                key: key(WAITING).public_key(),
                owner: a.jo,
            },
        )
        .unwrap()
        .id;
    let proof = a.proof(JO, a.jo, waiting, WAITING);
    assert!(denied(a.person(JO).bot_bind(waiting, &proof)));
    a.person(JO)
        .apply(
            [21; 16],
            a.revision(),
            ApproveBotWithKey {
                bot: waiting,
                key: key(WAITING).public_key(),
            },
        )
        .unwrap();
    a.person(JO).bot_bind(waiting, &proof).unwrap();
    assert_eq!(
        a.accepted(waiting, &[JO]),
        vec![(waiting, key(WAITING).public_key())]
    );
}

#[test]
fn a_revoked_runner_or_removed_bot_is_no_longer_served() {
    let a = atlas();
    a.person(JO)
        .bot_bind(a.build, &a.proof(JO, a.jo, a.build, BUILD))
        .unwrap();
    // A reader whose device list no longer has the runner refuses it.
    assert!(a.accepted(a.build, &[JO_SECOND]).is_empty());
    // Revoking the runner device: the server stops serving it.
    let runner = a.person(JO).view().unwrap().people.unwrap().device;
    a.add_device(JO_SECOND);
    a.person(MINA)
        .apply([30; 16], a.revision(), RevokeDevice(runner))
        .unwrap();
    assert!(a.read(MINA, &[a.build]).is_empty());

    // A removed bot.
    let b = atlas();
    b.person(JO)
        .bot_bind(b.build, &b.proof(JO, b.jo, b.build, BUILD))
        .unwrap();
    b.person(JO)
        .apply([31; 16], b.revision(), RemoveBot(b.build))
        .unwrap();
    assert!(b.read(MINA, &[b.build]).is_empty());
    assert!(denied(
        b.person(JO)
            .bot_bind(b.build, &b.proof(JO, b.jo, b.build, BUILD))
    ));
}

#[test]
fn a_reader_outside_the_channel_or_a_bot_is_refused() {
    let a = atlas();
    assert!(denied(a.person(MINA).bot_keys([9; 16], &[a.build])));
}
