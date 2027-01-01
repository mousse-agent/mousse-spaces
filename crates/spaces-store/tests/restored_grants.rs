//! Evidence for D5 on open channels (mousse #4320, docs/plans/
//! groups-access-decisions.md; this repo's docs/stage4-open-channel-answers.md).
//!
//! A bot's ordinary public reply commits only on an `answer` right. Each
//! case grants Jo that right (Jo's own, or through role Ops), lets Build
//! answer once, keeps a copy of the server's whole store, revokes the right,
//! then restores the copy, so the revoked grant is back on the disk. Build
//! then answers a new mention three ways: with no gate, with a gate that
//! cannot confirm yet (behind the keeper), and with one that caught up (the
//! right is absent at its head). Every reply goes through the real
//! `check_reply`, inside the committing transaction.
//!
//! The matrix is 2 keeper configurations (named in the Group's genesis, or
//! none) x 2 grant kinds (own, role). The expectations below are this
//! branch's current behaviour.
use spaces_core::{
    rights::AnswerRight,
    wire::{Message, Meta},
    Command, Id,
};
use spaces_store::{Answers, Error, Refused, Service, SoftwareKey};
use std::path::Path;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

const MINA: u8 = 1;
const JO: u8 = 2;
const BUILD: u8 = 10;
const OPS: Id = [0x0b; 16];

#[derive(Clone, Copy)]
enum Grant {
    /// Jo, by name.
    Own,
    /// Role Ops, of which Jo is a member.
    Role,
}

/// The server's gate double: what it says at its head.
struct Gate(Result<(), Refused>);
impl Answers for Gate {
    fn may_ask(&mut self, _: Id, _: Id) -> Result<(), Refused> {
        self.0
    }
}

/// What Build's open-channel answer got in each situation.
#[derive(Debug)]
struct Outcome {
    /// Before anything: the grant is valid and confirmed.
    fresh: Result<(), String>,
    /// After the restore, with no gate asked.
    restored_no_gate: Result<(), String>,
    /// After the restore, the gate behind the keeper: cannot confirm.
    restored_behind: Result<(), String>,
    /// After the restore, the gate caught up: the right is absent.
    restored_caught_up: Result<(), String>,
}

fn code<T>(r: spaces_store::Result<T>) -> Result<(), String> {
    match r {
        Ok(_) => Ok(()),
        Err(Error::Unconfirmed) => Err("unconfirmed".into()),
        Err(Error::Policy(p)) => Err(p.to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}

struct Atlas {
    root: tempfile::TempDir,
    store: Option<Service>,
    group: Id,
    general: Id,
    owner: Id,
    jo: Id,
    build: Id,
}

impl Atlas {
    fn new(keeper: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
        let mina = store.session(g.group, &key(MINA)).unwrap();
        let jo = mina
            .apply(
                [2; 16],
                1,
                Command::Admit {
                    display: "Jo".into(),
                    key: key(JO).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        let build = mina
            .apply(
                [3; 16],
                2,
                Command::RegisterBot {
                    name: "Build".into(),
                    key: key(BUILD).public_key(),
                },
            )
            .unwrap()
            .id;
        if keeper {
            use spaces_core::wire::genesis::{GenesisRecord, Keepers};
            let signed = GenesisRecord {
                group: g.group,
                owner_device: key(MINA).public_key(),
                owner_stay: g.owner,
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
            mina.submit_genesis(&signed).unwrap();
        }
        Self {
            root,
            store: Some(store),
            group: g.group,
            general: g.general,
            owner: g.owner,
            jo,
            build,
        }
    }

    fn store(&self) -> &Service {
        self.store.as_ref().unwrap()
    }

    fn owner_does(&self, op: u8, command: Command) {
        let s = self.store().session(self.group, &key(MINA)).unwrap();
        let rev = s.view().unwrap().revision;
        s.apply([op; 16], rev, command).unwrap();
    }

    fn right(&self, roles: Vec<Id>, people: Vec<Id>) -> Command {
        Command::SetAnswerRight {
            bot: self.build,
            right: AnswerRight {
                everyone: false,
                roles,
                people,
            },
        }
    }

    fn grant(&self, grant: Grant) {
        match grant {
            Grant::Own => self.owner_does(10, self.right(vec![], vec![self.jo])),
            Grant::Role => {
                self.owner_does(
                    10,
                    Command::SaveRole {
                        role: OPS,
                        name: "Ops".into(),
                        members: vec![self.jo],
                    },
                );
                self.owner_does(11, self.right(vec![OPS], vec![]));
            }
        }
    }

    /// Jo mentions Build in General (message `n`); Build answers it with
    /// message `reply`, asking `gate` if given.
    fn answer(&self, n: u8, reply: u8, gate: Option<&mut dyn Answers>) -> Result<(), String> {
        // Jo asks as Jo; Build, Mina's bot, answers under Mina.
        let sign = |author: u8, id: u8, mentions: Vec<Id>, bot: Option<Id>| {
            let member = if author == JO { self.jo } else { self.owner };
            let raw = Message {
                group: self.group,
                channel: self.general,
                id: [id; 16],
                member,
                author: key(author).public_key(),
                created: 1,
                text: format!("Message {id}"),
            }
            .signed(&key(author))
            .unwrap();
            let meta = Meta::for_message(&raw, mentions, bot)
                .unwrap()
                .signed_with(&key(author))
                .unwrap();
            (raw, meta)
        };
        let (ask, ask_meta) = sign(JO, n, vec![self.build], None);
        self.store()
            .session(self.group, &key(JO))
            .unwrap()
            .send_with(&ask, Some(&ask_meta), 1)
            .unwrap();
        let (raw, meta) = sign(BUILD, reply, vec![], Some(self.build));
        code(
            self.store()
                .session(self.group, &key(BUILD))
                .unwrap()
                .send_reply(
                    &raw,
                    &meta,
                    spaces_store::Extra::default(),
                    &spaces_core::wire::bots::Reply {
                        question: [n; 16],
                        ..Default::default()
                    },
                    gate,
                    1,
                ),
        )
    }

    fn snapshot(&mut self, into: &Path) {
        self.store = None;
        copy_tree(self.root.path(), into);
        self.store = Some(Service::open(self.root.path()).unwrap());
    }

    fn restore(&mut self, from: &Path) {
        self.store = None;
        std::fs::remove_dir_all(self.root.path()).unwrap();
        copy_tree(from, self.root.path());
        self.store = Some(Service::open(self.root.path()).unwrap());
    }
}

/// Grant, answer once, keep a copy, revoke, restore the copy, answer again.
fn run(keeper: bool, grant: Grant) -> Outcome {
    let mut a = Atlas::new(keeper);
    a.grant(grant);
    let fresh = a.answer(1, 101, Some(&mut Gate(Ok(()))));
    let copy = tempfile::tempdir().unwrap();
    a.snapshot(copy.path());
    // Revoked: nobody may ask Build any more, on this disk too.
    a.owner_does(20, a.right(vec![], vec![]));
    assert_eq!(
        a.answer(2, 102, Some(&mut Gate(Ok(())))),
        Err("access_denied".into())
    );
    a.restore(copy.path());
    Outcome {
        fresh,
        restored_no_gate: a.answer(3, 103, None),
        restored_behind: a.answer(4, 104, Some(&mut Gate(Err(Refused::Unconfirmed)))),
        restored_caught_up: a.answer(5, 105, Some(&mut Gate(Err(Refused::Unconfirmed)))),
    }
}

fn unconfirmed() -> Result<(), String> {
    Err("unconfirmed".into())
}

#[test]
fn keeper_named_own_grant_is_refused_after_a_restore() {
    let o = run(true, Grant::Own);
    assert_eq!(o.fresh, Ok(()), "{o:?}");
    assert_eq!(o.restored_no_gate, unconfirmed(), "{o:?}");
    assert_eq!(o.restored_behind, unconfirmed(), "{o:?}");
    assert_eq!(o.restored_caught_up, unconfirmed(), "{o:?}");
}

#[test]
fn keeper_named_role_grant_is_refused_after_a_restore() {
    let o = run(true, Grant::Role);
    assert_eq!(o.fresh, Ok(()), "{o:?}");
    assert_eq!(o.restored_no_gate, unconfirmed(), "{o:?}");
    assert_eq!(o.restored_behind, unconfirmed(), "{o:?}");
    assert_eq!(o.restored_caught_up, unconfirmed(), "{o:?}");
}

/// CURRENT behaviour without a keeper: the store decides alone, so the
/// restored, revoked grant is used. This is the gap for the owner's decision.
#[test]
fn no_keeper_own_grant_is_revived_by_a_restore() {
    let o = run(false, Grant::Own);
    assert_eq!(o.fresh, Ok(()), "{o:?}");
    assert_eq!(o.restored_no_gate, Ok(()), "{o:?}");
    assert_eq!(o.restored_behind, Ok(()), "{o:?}");
    assert_eq!(o.restored_caught_up, Ok(()), "{o:?}");
}

/// CURRENT behaviour without a keeper, through a role: revived just the same.
#[test]
fn no_keeper_role_grant_is_revived_by_a_restore() {
    let o = run(false, Grant::Role);
    assert_eq!(o.fresh, Ok(()), "{o:?}");
    assert_eq!(o.restored_no_gate, Ok(()), "{o:?}");
    assert_eq!(o.restored_behind, Ok(()), "{o:?}");
    assert_eq!(o.restored_caught_up, Ok(()), "{o:?}");
}
