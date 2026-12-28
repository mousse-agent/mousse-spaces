//! D7 admission: crashes, lost acknowledgements, restarts, stale consent.
//! `World` is the Group server and owner stream; the database is the
//! profile's and survives a "restart" (a fresh engine over the same file).
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const ME: Id = [1; 16];
const OWNER: Id = [2; 16];
const ANA: Id = [3; 16];
const KIM: Id = [4; 16];
const DESIGN: Id = [7; 16];
const GROUP: &str = "g1";

#[derive(Default)]
struct World {
    /// Group server: registrations by journal op, and the bot kinds' state.
    registered: BTreeMap<String, Id>,
    pending: BTreeSet<Id>,
    enabled: BTreeSet<Id>,
    withdrawn: BTreeSet<Id>,
    rights: BTreeMap<Id, AnswerRight>,
    /// Owner stream entries by intent.
    records: BTreeMap<[u8; 32], Vec<u8>>,
    /// Role Design's members and the revision each joined at.
    design: Vec<(Id, u64)>,
    group_owner: Id,
    revision: u64,
    /// Faults for the next call of each step.
    lose_register_ack: bool,
    drop_register: bool,
    lose_record_ack: bool,
    lose_approve_ack: bool,
    record_down: bool,
    /// The register signature's 60 seconds have passed.
    expired: bool,
    departed: bool,
    next: u8,
}

impl World {
    fn new() -> Self {
        Self {
            design: vec![(ANA, 3)],
            group_owner: OWNER,
            revision: 5,
            next: 0x40,
            ..Self::default()
        }
    }
    fn visible(&self) -> Vec<Id> {
        self.enabled.iter().copied().collect()
    }
}

fn h(id: &Id) -> String {
    hex::encode(id)
}

impl Ports for &mut World {
    async fn snapshot(&mut self) -> Result<Snapshot> {
        if self.departed {
            return Err(ACCESS_DENIED);
        }
        let group: Id = [9; 16];
        let members = [ME, OWNER, ANA, KIM]
            .iter()
            .map(|m| Member {
                member_id: h(m),
                admin: *m == self.group_owner,
            })
            .collect();
        let joins = self
            .design
            .iter()
            .map(|(m, at)| Join {
                role: h(&DESIGN),
                stay: h(m),
                join_id: join_id(&group, &DESIGN, m, *at),
            })
            .collect();
        Ok(Snapshot {
            group_id: GROUP.into(),
            roles_version: self.revision,
            owner: h(&ME),
            group_owner: h(&self.group_owner),
            members,
            roles: vec![Role {
                id: h(&DESIGN),
                joins,
            }],
        })
    }
    fn me(&self) -> Id {
        ME
    }
    async fn register(&mut self, op: &str, _name: &str) -> Step<Id> {
        if let Some(id) = self.registered.get(op) {
            return Step::Done(*id);
        }
        if std::mem::take(&mut self.drop_register) {
            return Step::Uncertain;
        }
        if self.expired {
            return Step::Uncertain;
        }
        self.next += 1;
        let id = [self.next; 16];
        self.registered.insert(op.into(), id);
        self.pending.insert(id);
        self.revision += 1;
        if std::mem::take(&mut self.lose_register_ack) {
            return Step::Uncertain;
        }
        Step::Done(id)
    }
    async fn never_registered(&mut self, op: &str) -> Result<bool> {
        Ok(!self.registered.contains_key(op) && self.expired)
    }
    async fn record(&mut self, intent: &[u8; 32], plain: &[u8]) -> Step<()> {
        if self.record_down {
            return Step::Uncertain;
        }
        match self.records.get(intent) {
            Some(p) if p == plain => return Step::Done(()),
            Some(_) => return Step::Refused(CANNOT_CHECK),
            None => {}
        }
        self.records.insert(*intent, plain.to_vec());
        if std::mem::take(&mut self.lose_record_ack) {
            return Step::Uncertain;
        }
        Step::Done(())
    }
    async fn approve(&mut self, _op: &str, bot: Id) -> Step<()> {
        if self.enabled.contains(&bot) {
            return Step::Done(());
        }
        if !self.pending.remove(&bot) {
            return Step::Refused(CANNOT_CHECK);
        }
        self.enabled.insert(bot);
        if std::mem::take(&mut self.lose_approve_ack) {
            return Step::Uncertain;
        }
        Step::Done(())
    }
    async fn withdraw(&mut self, _op: &str, bot: Id) -> Step<()> {
        if self.withdrawn.contains(&bot) {
            return Step::Done(());
        }
        if !self.pending.remove(&bot) {
            return Step::Refused(CANNOT_CHECK);
        }
        self.withdrawn.insert(bot);
        Step::Done(())
    }
    async fn grant(&mut self, _op: &str, bot: Id, right: &AnswerRight) -> Step<()> {
        self.rights.insert(bot, right.clone());
        Step::Done(())
    }
    async fn mine(&mut self, bot: Id) -> Result<bool> {
        Ok(self.enabled.contains(&bot))
    }
}

fn db() -> Connection {
    Connection::open_in_memory().unwrap()
}

fn block<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// What the desktop sends after the owner reviewed `snapshot`: Design may
/// ask, as its members were shown.
fn consent(world: &mut World, op: &str) -> AddInput {
    let snap = block(async { (&mut *world).snapshot().await }).unwrap();
    let agreed = snap.roles[0].joins.clone();
    AddInput {
        group_id: GROUP.into(),
        channel_id: h(&[5; 16]),
        mousse_bot_id: "bot-notes".into(),
        op_id: op.into(),
        snapshot_id: snap.id(),
        roles_version: snap.roles_version,
        digest: "d".repeat(64),
        admission: Admission {
            owner: h(&ME),
            name: "Notes".into(),
            about: "".into(),
            skills: vec![],
            grants: vec![Grant {
                ability: "answer".into(),
                ability_version: 1,
                scope: vec![],
                to: vec![json!({"role": h(&DESIGN)})],
                agreed,
                group_owner: h(&OWNER),
                alone: false,
                tools: None,
            }],
        },
    }
}

fn run(db: &Connection, world: &mut World, input: AddInput) -> Result<Id> {
    block(add(db, &mut &mut *world, GROUP, input))
}

fn lookup(db: &Connection, world: &mut World, op: &str, digest: &str) -> Value {
    block(status(
        db,
        &mut &mut *world,
        GROUP,
        StatusInput {
            group_id: GROUP.into(),
            op_id: op.into(),
            digest: digest.into(),
        },
    ))
    .unwrap()
}

#[test]
fn one_visible_bot_only_after_every_step_and_an_identical_retry_returns_it() {
    let (db, mut w) = (db(), World::new());
    let input = consent(&mut w, "op1");
    assert_eq!(lookup(&db, &mut w, "op1", &input.digest)["state"], "absent");
    let bot = run(&db, &mut w, input.clone()).unwrap();
    assert_eq!(w.visible(), [bot]);
    assert_eq!(w.records.len(), 1);
    // Only me, and the agreed Design join (Ana).
    let mut people = vec![ME, ANA];
    people.sort();
    assert_eq!(w.rights[&bot].people, people);
    assert!(w.rights[&bot].roles.is_empty());
    assert_eq!(run(&db, &mut w, input.clone()).unwrap(), bot);
    assert_eq!(w.registered.len(), 1);
    let s = lookup(&db, &mut w, "op1", &input.digest);
    assert_eq!(
        (s["state"].clone(), s["botId"].clone()),
        (json!("committed"), json!(h(&bot)))
    );
    assert_eq!(joined(&db, GROUP).unwrap(), ["bot-notes"]);
}

#[test]
fn a_crash_after_the_registration_resumes_without_a_second_bot() {
    let (db, mut w) = (db(), World::new());
    let input = consent(&mut w, "op1");
    w.lose_register_ack = true;
    assert_eq!(run(&db, &mut w, input.clone()), Err(UNCERTAIN));
    // Registered but hidden: nobody sees or can use it.
    assert!(w.visible().is_empty());
    assert_eq!(
        lookup(&db, &mut w, "op1", &input.digest)["state"],
        "committed"
    );
    // Restart: a fresh engine over the same profile file.
    let bot = run(&db, &mut w, input).unwrap();
    assert_eq!(w.registered.len(), 1);
    assert_eq!(w.visible(), [bot]);
}

#[test]
fn a_crash_after_the_owner_record_resumes_from_it() {
    let (db, mut w) = (db(), World::new());
    let input = consent(&mut w, "op1");
    w.lose_record_ack = true;
    assert_eq!(run(&db, &mut w, input.clone()), Err(UNCERTAIN));
    assert!(w.visible().is_empty());
    w.lose_approve_ack = true;
    assert_eq!(run(&db, &mut w, input.clone()), Err(UNCERTAIN));
    let bot = run(&db, &mut w, input).unwrap();
    assert_eq!((w.records.len(), w.visible()), (1, vec![bot]));
}

#[test]
fn after_abandonment_a_replay_and_a_late_ack_never_turn_the_bot_on() {
    let (db, mut w) = (db(), World::new());
    let input = consent(&mut w, "op1");
    w.drop_register = true;
    assert_eq!(run(&db, &mut w, input.clone()), Err(UNCERTAIN));
    // The signature expired with no receipt: proof it never committed.
    w.expired = true;
    assert_eq!(run(&db, &mut w, input.clone()), Err(NOT_AVAILABLE));
    assert_eq!(lookup(&db, &mut w, "op1", &input.digest)["state"], "absent");
    // A late acknowledgement of that registration, then a replay after restart.
    w.registered.insert("op1:register".into(), [0x7f; 16]);
    w.pending.insert([0x7f; 16]);
    assert_eq!(run(&db, &mut w, input), Err(NOT_AVAILABLE));
    assert!(w.visible().is_empty());
    assert!(w.records.is_empty());
}

#[test]
fn kim_added_to_design_after_consent_gets_nothing_without_fresh_consent() {
    let (db, mut w) = (db(), World::new());
    let shown = consent(&mut w, "op1");
    // Kim joins Design after the owner looked, before the add arrives.
    w.design.push((KIM, 6));
    w.revision = 6;
    assert_eq!(run(&db, &mut w, shown.clone()), Err(STALE));
    assert!(w.registered.is_empty());
    assert_eq!(lookup(&db, &mut w, "op1", &shown.digest)["state"], "absent");
    // Kim joins after the bot was admitted: the right names people, not Design.
    let mut w = World::new();
    let input = consent(&mut w, "op2");
    let bot = run(&db, &mut w, input).unwrap();
    w.design.push((KIM, 9));
    assert!(!w.rights[&bot].people.contains(&KIM));
}

#[test]
fn a_member_who_leaves_a_role_and_comes_back_is_a_new_join() {
    let (db, mut w) = (db(), World::new());
    let shown = consent(&mut w, "op1");
    // Ana leaves Design and is added again: same people, new join.
    w.design = vec![(ANA, 8)];
    w.revision = 8;
    assert_eq!(run(&db, &mut w, shown), Err(STALE));
}

#[test]
fn a_changed_group_owner_or_admission_is_refused() {
    let (db, mut w) = (db(), World::new());
    let shown = consent(&mut w, "op1");
    w.group_owner = ANA;
    assert_eq!(run(&db, &mut w, shown.clone()), Err(STALE));
    // Built on another snapshot than the one it names.
    let mut w = World::new();
    let mut forged = consent(&mut w, "op2");
    forged.admission.grants[0].agreed.clear();
    assert_eq!(run(&db, &mut w, forged), Err(STALE));
    assert!(w.registered.is_empty());
}

#[test]
fn changed_intent_under_the_same_op_conflicts_and_changes_nothing_across_a_restart() {
    let (db, mut w) = (db(), World::new());
    let input = consent(&mut w, "op1");
    let bot = run(&db, &mut w, input.clone()).unwrap();
    for change in 0..3 {
        let mut other = input.clone();
        match change {
            0 => other.digest = "e".repeat(64),
            1 => other.admission.grants[0].tools = Some(vec![]),
            _ => other.channel_id = h(&[6; 16]),
        }
        assert_eq!(run(&db, &mut w, other), Err(CONFLICT));
    }
    assert_eq!(
        lookup(&db, &mut w, "op1", &"e".repeat(64))["state"],
        "conflict"
    );
    // Restart: still one bot, the same receipt.
    assert_eq!(run(&db, &mut w, input).unwrap(), bot);
    assert_eq!((w.registered.len(), w.visible()), (1, vec![bot]));
}

#[test]
fn a_newer_add_for_the_same_bot_first_ends_a_stuck_one_with_a_signed_withdrawal() {
    let (db, mut w) = (db(), World::new());
    let first = consent(&mut w, "op1");
    w.record_down = true;
    assert_eq!(run(&db, &mut w, first.clone()), Err(UNCERTAIN));
    let stuck = w.registered["op1:register"];
    // The owner adds it again under a new opId.
    let second = consent(&mut w, "op2");
    let bot = run(&db, &mut w, second.clone());
    // The owner stream is still down: the new add can't finish either, but
    // the stuck registration was withdrawn and can never be turned on.
    assert_eq!(bot, Err(UNCERTAIN));
    assert!(w.withdrawn.contains(&stuck));
    w.record_down = false;
    assert_eq!(run(&db, &mut w, first), Err(NOT_AVAILABLE));
    assert!(!w.enabled.contains(&stuck));
}

#[test]
fn a_committed_bot_is_not_returned_to_someone_who_left() {
    let (db, mut w) = (db(), World::new());
    let input = consent(&mut w, "op1");
    run(&db, &mut w, input.clone()).unwrap();
    w.departed = true;
    assert_eq!(run(&db, &mut w, input), Err(ACCESS_DENIED));
}

#[test]
fn every_new_ability_starts_at_only_me() {
    let (db, mut w) = (db(), World::new());
    let mut input = consent(&mut w, "op1");
    input.admission.grants.clear();
    let bot = run(&db, &mut w, input).unwrap();
    assert_eq!(
        w.rights[&bot],
        AnswerRight {
            everyone: false,
            roles: vec![],
            people: vec![ME],
        }
    );
}
