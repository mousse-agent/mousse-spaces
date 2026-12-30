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
    removed: BTreeSet<Id>,
    /// Channel placements, as (bot, channel hex).
    placed: Vec<(Id, String)>,
    place_down: bool,
    /// Bots whose rights version the server moved to 1: no holders.
    published: BTreeSet<Id>,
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
    approve_down: bool,
    grant_down: bool,
    remove_down: bool,
    record_down: bool,
    /// The register signature's 60 seconds have passed.
    expired: bool,
    departed: bool,
    next: u8,
    /// Every device of the member announced `bot-text-uncapped`.
    bot_text_uncapped: bool,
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

/// The commands journal opId of a local add's registration.
fn register_op(op: &str) -> String {
    step_op(GROUP, &Origin::Local.key(), op, "register")
}

fn h(id: &Id) -> String {
    hex::encode(id)
}

/// The engine's view: the world, and the profile's journal connection.
struct Fake<'a> {
    w: &'a mut World,
    db: &'a Connection,
}

impl std::ops::Deref for Fake<'_> {
    type Target = World;
    fn deref(&self) -> &World {
        self.w
    }
}
impl std::ops::DerefMut for Fake<'_> {
    fn deref_mut(&mut self) -> &mut World {
        self.w
    }
}

fn fake<'a>(db: &'a Connection, w: &'a mut World) -> Fake<'a> {
    Fake { w, db }
}

impl Ports for Fake<'_> {
    fn db(&self) -> &Connection {
        self.db
    }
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
        if self.approve_down {
            return Step::Uncertain;
        }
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
    async fn place(&mut self, _op: &str, bot: Id, channel: &str) -> Step<()> {
        if self.place_down {
            return Step::Uncertain;
        }
        if !self.placed.contains(&(bot, channel.to_string())) {
            self.placed.push((bot, channel.to_string()));
        }
        Step::Done(())
    }
    async fn remove(&mut self, _op: &str, bot: Id) -> Step<()> {
        if self.remove_down {
            return Step::Uncertain;
        }
        if self.removed.contains(&bot) || self.enabled.remove(&bot) {
            self.removed.insert(bot);
            return Step::Done(());
        }
        Step::Refused(CANNOT_CHECK)
    }
    async fn publish(&mut self, _op: &str, bot: Id, _expected: u64) -> Step<()> {
        if self.grant_down {
            return Step::Uncertain;
        }
        self.published.insert(bot);
        Step::Done(())
    }
    async fn mine(&mut self, bot: Id) -> Result<bool> {
        Ok(self.enabled.contains(&bot))
    }
    async fn bot_text_uncapped(&mut self) -> bool {
        self.bot_text_uncapped
    }
}

fn live_of(w: &mut World) -> Snapshot {
    let scratch = Connection::open_in_memory().unwrap();
    block(async { fake(&scratch, w).snapshot().await }).unwrap()
}

use super::super::personal_rights::may_answer;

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
    let scratch = Connection::open_in_memory().unwrap();
    let snap = block(async { fake(&scratch, world).snapshot().await }).unwrap();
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
                off: Vec::new(),
            }],
        },
    }
}

fn run(db: &Connection, world: &mut World, input: AddInput) -> Result<Id> {
    block(add(&mut fake(db, world), GROUP, input))
}

fn lookup(db: &Connection, world: &mut World, op: &str, digest: &str) -> Value {
    block(status(
        &mut fake(db, world),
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
    // The server learned only that its rights exist; the sealed record
    // lets me and the agreed Design join (Ana) ask, nobody else.
    assert!(w.published.contains(&bot));
    let now = live_of(&mut w);
    assert!(may_answer(&input.admission, &now, &h(&ME), false));
    assert!(may_answer(&input.admission, &now, &h(&ANA), false));
    assert!(!may_answer(&input.admission, &now, &h(&KIM), false));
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
    w.registered.insert(register_op("op1"), [0x7f; 16]);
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
    run(&db, &mut w, input.clone()).unwrap();
    w.design.push((KIM, 9));
    let now = live_of(&mut w);
    assert!(!may_answer(&input.admission, &now, &h(&KIM), false));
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
fn a_new_admission_keeps_its_name_within_64_characters() {
    let (db, mut w) = (db(), World::new());
    let mut long = consent(&mut w, "op1");
    long.admission.name = "n".repeat(65);
    assert_eq!(run(&db, &mut w, long), Err(INVALID));
    assert!(w.registered.is_empty());
    let mut at = consent(&mut w, "op2");
    at.admission.name = "n".repeat(64);
    assert!(run(&db, &mut w, at).is_ok());
}

#[test]
fn a_longer_name_waits_for_every_device_and_a_blank_one_never_passes() {
    // Past 64 characters, and ten times that.
    for (op, n) in [("op1", 65), ("op2", 640)] {
        let (db, mut w) = (db(), World::new());
        let mut long = consent(&mut w, op);
        long.admission.name = "n".repeat(n);
        // A device that has not announced it: refused, nothing registered.
        assert_eq!(run(&db, &mut w, long.clone()), Err(INVALID));
        assert!(w.registered.is_empty());
        // Every device announced it: added, under that name.
        w.bot_text_uncapped = true;
        let bot = run(&db, &mut w, long.clone()).unwrap();
        assert_eq!(w.visible(), [bot]);
    }
    let (db, mut w) = (db(), World::new());
    w.bot_text_uncapped = true;
    let mut blank = consent(&mut w, "op3");
    blank.admission.name = " ".repeat(100);
    assert_eq!(run(&db, &mut w, blank), Err(INVALID));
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
    let stuck = w.registered[&register_op("op1")];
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
    let bot = run(&db, &mut w, input.clone()).unwrap();
    let now = live_of(&mut w);
    // A fresh add that never set `answer`: its first sealed record carries
    // the answer ability at Only me, so its owner is answered.
    let plains: Vec<Vec<u8>> = w.records.values().cloned().collect();
    let (version, sealed) = super::super::personal_rights::latest(&plains, &h(&bot))
        .unwrap()
        .unwrap();
    assert_eq!(version, 1);
    let answer: Vec<_> = sealed
        .grants
        .iter()
        .filter(|g| g.ability == "answer")
        .collect();
    assert_eq!(answer.len(), 1, "{:?}", sealed.grants);
    assert!(answer[0].to.is_empty() && answer[0].agreed.is_empty());
    assert_eq!(answer[0].group_owner, now.group_owner);
    assert!(may_answer(&sealed, &now, &h(&ME), false));
    for other in [OWNER, ANA, KIM] {
        assert!(!may_answer(&sealed, &now, &h(&other), false));
    }
    // The same request again: the same bot, nothing recorded twice.
    assert_eq!(run(&db, &mut w, input).unwrap(), bot);
    assert_eq!(w.records.len(), 1);
}

#[test]
fn an_answer_grant_given_at_admission_is_sealed_as_given() {
    let (db, mut w) = (db(), World::new());
    let input = consent(&mut w, "op1");
    let bot = run(&db, &mut w, input.clone()).unwrap();
    let plains: Vec<Vec<u8>> = w.records.values().cloned().collect();
    let (_, sealed) = super::super::personal_rights::latest(&plains, &h(&bot))
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&sealed.grants).unwrap(),
        serde_json::to_value(&input.admission.grants).unwrap()
    );
}

// ---- The paired phone's route. ----

const T0: u64 = 1_000_000;

fn phone(n: u8) -> Origin {
    granted(n, 0)
}

/// Phone `n` in its Full access period `period`: same identity, new binding.
fn granted(n: u8, period: u8) -> Origin {
    Origin::Phone {
        identity: vec![n; 8],
        binding: vec![n, period, 0xb1],
    }
}

fn expire(db: &Connection, w: &mut World, who: &Origin, op: &str) -> Value {
    block(phone_expire(&mut fake(db, w), GROUP, who, op, T0)).unwrap()
}

fn reserve(
    db: &Connection,
    w: &mut World,
    who: &Origin,
    input: &AddInput,
    now: u64,
) -> Result<Value> {
    block(phone_reserve(
        &mut fake(db, w),
        GROUP,
        who,
        &input.op_id,
        &input.digest,
        &input.mousse_bot_id,
        now,
    ))
}

/// Every pending request of `who`, page by page.
fn pending(db: &Connection, who: &Origin, now: u64) -> Vec<Value> {
    let (mut all, mut after) = (Vec::new(), None::<String>);
    loop {
        let page = phone_pending(db, GROUP, who, now, after.as_deref()).unwrap();
        all.extend(page["pending"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => return all,
        }
    }
}

fn confirm(db: &Connection, w: &mut World, who: &Origin, input: AddInput, now: u64) -> Result<Id> {
    block(phone_confirm(&mut fake(db, w), GROUP, who, input, now))
}

fn exclude(db: &Connection, w: &mut World, who: &Origin, op: &str, reason: &str) -> Value {
    block(phone_exclude(&mut fake(db, w), GROUP, who, op, reason, T0)).unwrap()
}

fn pstatus(db: &Connection, w: &mut World, who: &Origin, op: &str, now: u64) -> Value {
    block(phone_status(&mut fake(db, w), GROUP, who, op, now)).unwrap()
}

/// A profile file two connections (two processes) open.
fn file() -> (tempfile::TempDir, Connection, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.sqlite");
    let a = Connection::open(&path).unwrap();
    let b = Connection::open(&path).unwrap();
    a.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    b.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    (dir, a, b)
}

#[test]
fn a_reserved_op_ended_before_submission_refuses_a_late_submit_after_restart() {
    let (_dir, a, b) = file();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    assert_eq!(
        reserve(&a, &mut w, &phone(1), &input, T0).unwrap()["state"],
        "confirm_on_computer"
    );
    // The owner declines on the computer, in another process.
    let ended = exclude(&b, &mut w, &phone(1), "op1", "declined");
    assert_eq!(
        (ended["state"].clone(), ended["reason"].clone()),
        (json!("refused"), json!("declined"))
    );
    // A delayed confirmation under that opId: refused, nothing registered.
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input.clone(), T0),
        Err(NOT_AVAILABLE)
    );
    assert!(w.registered.is_empty());
    // Restart: the terminal state holds, and an identical re-reserve can't revive it.
    drop((a, b));
    let a = Connection::open(_dir.path().join("profile.sqlite")).unwrap();
    assert_eq!(
        pstatus(&a, &mut w, &phone(1), "op1", T0)["state"],
        "refused"
    );
    assert_eq!(
        reserve(&a, &mut w, &phone(1), &input, T0).unwrap()["state"],
        "refused"
    );
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input, T0),
        Err(NOT_AVAILABLE)
    );
}

#[test]
fn confirm_and_exclusion_racing_on_two_connections_end_exactly_one_way() {
    // Exclusion first: the confirmation finds it ended.
    let (_dir, a, b) = file();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    reserve(&a, &mut w, &phone(1), &input, T0).unwrap();
    exclude(&b, &mut w, &phone(1), "op1", "unconfirmed");
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input, T0),
        Err(NOT_AVAILABLE)
    );
    assert!(w.registered.is_empty());

    // Confirmation first, stuck after registering: the exclusion can only
    // end it with the signed withdrawal, and then nothing turns it on.
    let (_dir, a, b) = file();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    reserve(&a, &mut w, &phone(1), &input, T0).unwrap();
    w.record_down = true;
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input.clone(), T0),
        Err(UNCERTAIN)
    );
    let ended = exclude(&b, &mut w, &phone(1), "op1", "lost");
    assert_eq!(ended["state"], "refused");
    w.record_down = false;
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input, T0),
        Err(NOT_AVAILABLE)
    );
    assert!(w.visible().is_empty());
    assert_eq!(w.withdrawn.len(), 1);
}

#[test]
fn revoking_a_phone_ends_its_pending_requests_for_good() {
    let db = db();
    let mut w = World::new();
    let queued = consent(&mut w, "op1");
    reserve(&db, &mut w, &phone(1), &queued, T0).unwrap();
    assert_eq!(
        block(phone_revoke(&mut fake(&db, &mut w), &phone(1), T0)).unwrap(),
        0
    );
    assert_eq!(
        confirm(&db, &mut w, &phone(1), queued.clone(), T0),
        Err(NOT_AVAILABLE)
    );
    assert_eq!(
        pstatus(&db, &mut w, &phone(1), "op1", T0)["reason"],
        "revoked"
    );
    // Even after reauthorization the binding's old requests never come back.
    let mut again = queued.clone();
    again.op_id = "op2".into();
    assert_eq!(
        reserve(&db, &mut w, &phone(1), &again, T0),
        Err(NOT_AVAILABLE)
    );
    assert!(w.registered.is_empty());

    // Revoked while a confirmed add is stuck before approval: withdrawn.
    let db = Connection::open_in_memory().unwrap();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    reserve(&db, &mut w, &phone(2), &input, T0).unwrap();
    w.record_down = true;
    assert_eq!(
        confirm(&db, &mut w, &phone(2), input.clone(), T0),
        Err(UNCERTAIN)
    );
    block(phone_revoke(&mut fake(&db, &mut w), &phone(2), T0)).unwrap();
    w.record_down = false;
    assert_eq!(
        confirm(&db, &mut w, &phone(2), input, T0),
        Err(NOT_AVAILABLE)
    );
    assert!(w.visible().is_empty());
}

#[test]
fn two_phones_queue_the_same_bot_and_only_one_is_admitted() {
    let db = db();
    let mut w = World::new();
    let first = consent(&mut w, "same-op");
    // Identical opIds from two phones are separate requests.
    reserve(&db, &mut w, &phone(1), &first, T0).unwrap();
    reserve(&db, &mut w, &phone(2), &first, T0).unwrap();
    let bot = confirm(&db, &mut w, &phone(1), first.clone(), T0).unwrap();
    // The other is closed as stale, naming nobody.
    assert_eq!(confirm(&db, &mut w, &phone(2), first, T0), Err(STALE));
    let other = pstatus(&db, &mut w, &phone(2), "same-op", T0);
    assert_eq!(
        (other["state"].clone(), other["reason"].clone()),
        (json!("refused"), json!("stale"))
    );
    assert_eq!(
        pstatus(&db, &mut w, &phone(1), "same-op", T0)["botId"],
        json!(h(&bot))
    );
    assert_eq!((w.registered.len(), w.visible()), (1, vec![bot]));
    // A guessed foreign ID is absent.
    assert_eq!(
        pstatus(&db, &mut w, &phone(3), "same-op", T0)["state"],
        "absent"
    );
}

#[test]
fn a_local_add_closes_a_queued_phone_request_for_the_same_bot() {
    let db = db();
    let mut w = World::new();
    let asked = consent(&mut w, "op1");
    reserve(&db, &mut w, &phone(1), &asked, T0).unwrap();
    let local = consent(&mut w, "op1");
    let bot = run(&db, &mut w, local).unwrap();
    assert_eq!(confirm(&db, &mut w, &phone(1), asked, T0), Err(STALE));
    assert_eq!(w.visible(), [bot]);
}

#[test]
fn a_phone_retry_after_a_restart_finds_its_original_bot() {
    let (dir, a, _b) = file();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    reserve(&a, &mut w, &phone(1), &input, T0).unwrap();
    w.lose_register_ack = true;
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input.clone(), T0),
        Err(UNCERTAIN)
    );
    drop(a);
    let a = Connection::open(dir.path().join("profile.sqlite")).unwrap();
    let s = pstatus(&a, &mut w, &phone(1), "op1", T0 + 1);
    assert_eq!(s["state"], "added");
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input, T0 + 2).unwrap(),
        w.visible()[0]
    );
    assert_eq!(w.registered.len(), 1);
}

#[test]
fn a_phone_queues_any_number_of_bots_but_one_request_per_bot_and_reservations_expire() {
    let db = db();
    let mut w = World::new();
    let mut input = consent(&mut w, "op1");
    reserve(&db, &mut w, &phone(1), &input, T0).unwrap();
    // A second request for the same bot from the same phone.
    input.op_id = "op2".into();
    assert_eq!(
        reserve(&db, &mut w, &phone(1), &input, T0),
        Err(Failure("limit"))
    );
    // Well past the old three-request queue: 30 bots wait at once.
    for n in 2..=30 {
        input.op_id = format!("op{}", n + 1);
        input.mousse_bot_id = format!("bot-{n}");
        assert_eq!(
            reserve(&db, &mut w, &phone(1), &input, T0).unwrap()["state"],
            "confirm_on_computer"
        );
    }
    assert_eq!(pending(&db, &phone(1), T0).len(), 30);
    // A revoked phone still gets nothing, however short its queue.
    block(phone_revoke(&mut fake(&db, &mut w), &phone(2), T0)).unwrap();
    input.op_id = "op-revoked".into();
    input.mousse_bot_id = "bot-revoked".into();
    assert_eq!(
        reserve(&db, &mut w, &phone(2), &input, T0),
        Err(NOT_AVAILABLE)
    );
    // A changed digest under a reserved opId conflicts.
    let mut changed = consent(&mut w, "op1");
    changed.digest = "e".repeat(64);
    assert_eq!(reserve(&db, &mut w, &phone(1), &changed, T0), Err(CONFLICT));
    // An identical retry never extends the deadline; past it, refused.
    let first = consent(&mut w, "op1");
    reserve(&db, &mut w, &phone(1), &first, T0 + RESERVATION_MS - 1).unwrap();
    assert_eq!(
        confirm(&db, &mut w, &phone(1), first, T0 + RESERVATION_MS),
        Err(NOT_AVAILABLE)
    );
    assert_eq!(
        pstatus(&db, &mut w, &phone(1), "op1", T0)["reason"],
        "expired"
    );
    assert!(w.registered.is_empty());
}

#[test]
fn an_abandoned_reservation_expires_and_frees_its_bot_and_long_lists_page() {
    let db = db();
    let mut w = World::new();
    let mut input = consent(&mut w, "op1");
    reserve(&db, &mut w, &phone(1), &input, T0).unwrap();
    // Before the deadline the same bot is still one pending request.
    input.op_id = "op2".into();
    let late = T0 + RESERVATION_MS - 1;
    assert_eq!(
        reserve(&db, &mut w, &phone(1), &input, late),
        Err(Failure("limit"))
    );
    // Abandoned past its deadline: no longer listed, and the bot is free.
    assert!(pending(&db, &phone(1), T0 + RESERVATION_MS).is_empty());
    assert_eq!(
        pstatus(&db, &mut w, &phone(1), "op1", T0 + RESERVATION_MS)["reason"],
        "expired"
    );
    let again = T0 + RESERVATION_MS + 1;
    assert_eq!(
        reserve(&db, &mut w, &phone(1), &input, again).unwrap()["state"],
        "confirm_on_computer"
    );
    // The expired one still never confirms.
    let expired = consent(&mut w, "op1");
    assert_eq!(
        confirm(&db, &mut w, &phone(1), expired, again),
        Err(NOT_AVAILABLE)
    );
    // 250 pending requests come back complete over pages of 100.
    for n in 0..249 {
        input.op_id = format!("many{n}");
        input.mousse_bot_id = format!("bot-{n:03}");
        reserve(&db, &mut w, &phone(1), &input, again).unwrap();
    }
    let first = phone_pending(&db, GROUP, &phone(1), again, None).unwrap();
    assert_eq!(first["pending"].as_array().unwrap().len(), 100);
    assert!(first["next"].is_string());
    let all = pending(&db, &phone(1), again);
    assert_eq!(all.len(), 250);
    let mut bots: Vec<&str> = all
        .iter()
        .map(|p| p["mousseBotId"].as_str().unwrap())
        .collect();
    bots.dedup();
    assert_eq!(bots.len(), 250);
    // Another phone sees none of them.
    assert!(pending(&db, &phone(2), again).is_empty());
}

#[test]
fn closing_an_unsent_op_excludes_it_for_good_and_an_add_that_came_first_wins() {
    // Exclusion first: absence and the exclusion in one transaction.
    let (dir, a, _b) = file();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    assert_eq!(pstatus(&a, &mut w, &phone(1), "op1", T0)["state"], "absent");
    let closed = expire(&a, &mut w, &phone(1), "op1");
    assert_eq!(
        (closed["state"].clone(), closed["reason"].clone()),
        (json!("refused"), json!("expired"))
    );
    // A lost reply: the retry returns the durable outcome.
    assert_eq!(expire(&a, &mut w, &phone(1), "op1"), closed);
    // The delayed add, after a restart: refused, nothing registered.
    drop(a);
    let a = Connection::open(dir.path().join("profile.sqlite")).unwrap();
    assert_eq!(
        reserve(&a, &mut w, &phone(1), &input, T0).unwrap()["state"],
        "refused"
    );
    assert_eq!(
        confirm(&a, &mut w, &phone(1), input.clone(), T0),
        Err(NOT_AVAILABLE)
    );
    assert!(w.registered.is_empty());
    // The same opId from another phone is its own.
    assert_eq!(
        reserve(&a, &mut w, &phone(2), &input, T0).unwrap()["state"],
        "confirm_on_computer"
    );

    // Add first: the close returns its actual state and ends nothing.
    let db = db();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    reserve(&db, &mut w, &phone(1), &input, T0).unwrap();
    assert_eq!(
        expire(&db, &mut w, &phone(1), "op1")["state"],
        "confirm_on_computer"
    );
    let bot = confirm(&db, &mut w, &phone(1), input, T0).unwrap();
    assert_eq!(
        expire(&db, &mut w, &phone(1), "op1")["botId"],
        json!(h(&bot))
    );
}

#[test]
fn a_failed_write_is_unknown_and_excludes_nothing() {
    let db = db();
    let mut w = World::new();
    tables(&db).unwrap();
    db.execute_batch(
        "CREATE TEMP TRIGGER refuse BEFORE INSERT ON personal_admissions
         BEGIN SELECT RAISE(ABORT,'disk full'); END;",
    )
    .unwrap();
    assert_eq!(expire(&db, &mut w, &phone(1), "op1")["state"], "unknown");
    db.execute_batch("DROP TRIGGER refuse;").unwrap();
    assert_eq!(
        pstatus(&db, &mut w, &phone(1), "op1", T0)["state"],
        "absent"
    );
    let input = consent(&mut w, "op1");
    assert_eq!(
        reserve(&db, &mut w, &phone(1), &input, T0).unwrap()["state"],
        "confirm_on_computer"
    );
}

#[test]
fn a_regranted_phone_gets_no_old_answer_before_or_after_commit_or_restart() {
    // Before commit: revoked, then granted again under a new binding.
    let (dir, a, _b) = file();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    reserve(&a, &mut w, &granted(1, 0), &input, T0).unwrap();
    block(phone_revoke(&mut fake(&a, &mut w), &granted(1, 0), T0)).unwrap();
    let again = granted(1, 1);
    let call = |db: &Connection, w: &mut World| {
        block(phone_status(&mut fake(db, w), GROUP, &again, "op1", T0))
    };
    assert_eq!(call(&a, &mut w), Err(EARLIER_ACCESS));
    assert_eq!(reserve(&a, &mut w, &again, &input, T0), Err(EARLIER_ACCESS));
    assert_eq!(
        block(phone_expire(
            &mut fake(&a, &mut w),
            GROUP,
            &again,
            "op1",
            T0
        )),
        Err(EARLIER_ACCESS)
    );
    // ...and after a restart.
    drop(a);
    let a = Connection::open(dir.path().join("profile.sqlite")).unwrap();
    assert_eq!(call(&a, &mut w), Err(EARLIER_ACCESS));
    // A new opId under the new binding is fine.
    let mut fresh = consent(&mut w, "op2");
    fresh.mousse_bot_id = "bot-other".into();
    assert_eq!(
        reserve(&a, &mut w, &again, &fresh, T0).unwrap()["state"],
        "confirm_on_computer"
    );

    // After commit: the old result never reaches the regranted phone.
    let db = db();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    reserve(&db, &mut w, &granted(2, 0), &input, T0).unwrap();
    confirm(&db, &mut w, &granted(2, 0), input, T0).unwrap();
    let status = block(phone_status(
        &mut fake(&db, &mut w),
        GROUP,
        &granted(2, 1),
        "op1",
        T0,
    ));
    assert_eq!(status, Err(EARLIER_ACCESS));
    // A different phone with the same opId is independent.
    assert_eq!(
        pstatus(&db, &mut w, &granted(3, 0), "op1", T0)["state"],
        "absent"
    );
}

#[test]
fn the_deadline_is_returned_and_never_moves() {
    let db = db();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    let first = reserve(&db, &mut w, &phone(1), &input, T0).unwrap();
    assert_eq!(first["expires"], json!(T0 + RESERVATION_MS));
    let retry = reserve(&db, &mut w, &phone(1), &input, T0 + 5_000).unwrap();
    assert_eq!(retry["expires"], first["expires"]);
    assert_eq!(
        pstatus(&db, &mut w, &phone(1), "op1", T0 + 9_000)["expires"],
        first["expires"]
    );
    assert_eq!(
        pending(&db, &phone(1), T0 + 9_000),
        [json!({"opId": "op1", "mousseBotId": "bot-notes"})]
    );
}

#[test]
fn a_regrant_gets_a_full_queue_and_stale_requests_end_with_one_final_admission() {
    let db = db();
    let mut w = World::new();
    let old = granted(1, 0);
    // Three requests queued under the old grant; one confirmed and stuck.
    let mut inputs = Vec::new();
    for n in 0..3u8 {
        let mut i = consent(&mut w, &format!("old{n}"));
        i.mousse_bot_id = format!("bot-{n}");
        reserve(&db, &mut w, &old, &i, T0).unwrap();
        inputs.push(i);
    }
    w.record_down = true;
    let stuck = consent(&mut w, "old0");
    let mut stuck = stuck;
    stuck.mousse_bot_id = "bot-0".into();
    stuck.digest = inputs[0].digest.clone();
    assert_eq!(confirm(&db, &mut w, &old, stuck, T0), Err(UNCERTAIN));
    w.record_down = false;
    block(phone_revoke(&mut fake(&db, &mut w), &old, T0)).unwrap();
    // The new grant's queue is empty: three fresh requests fit.
    let new = granted(1, 1);
    let mut fresh = Vec::new();
    for n in 0..3u8 {
        let mut i = consent(&mut w, &format!("new{n}"));
        i.mousse_bot_id = format!("bot-{n}");
        assert_eq!(
            reserve(&db, &mut w, &new, &i, T0).unwrap()["state"],
            "confirm_on_computer"
        );
        fresh.push(i);
    }
    assert!(pending(&db, &old, T0).is_empty());
    // The same bot again: exactly one final admission, the stuck one withdrawn.
    let bot = confirm(&db, &mut w, &new, fresh.remove(0), T0).unwrap();
    assert_eq!(w.visible(), [bot]);
    assert_eq!(w.withdrawn.len(), 1);
}

/// Which binding's request holds the one final admission of `bot`.
fn final_origin(db: &Connection, bot: &str) -> Vec<Option<String>> {
    let mut q = db
        .prepare("SELECT binding FROM personal_admissions WHERE mousse_bot=? AND state='committed'")
        .unwrap();
    q.query_map([bot], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn binding_of(o: &Origin) -> Option<String> {
    o.binding_key()
}

/// The point at which the revocation lands, with or without the reply lost.
#[derive(Clone, Copy, Debug)]
enum Point {
    BeforeRegister,
    AfterRegister,
    AfterRecord,
    AfterApprove,
}

/// Reserve and confirm under the old grant, stopping at `point` (its reply
/// lost when `lost`), then revoke; then the regranted phone asks again.
fn revoke_at(point: Point, lost: bool) -> (Connection, World, Origin, Origin) {
    let db = db();
    let mut w = World::new();
    let (old, new) = (granted(1, 0), granted(1, 1));
    let input = consent(&mut w, "op1");
    reserve(&db, &mut w, &old, &input, T0).unwrap();
    match point {
        Point::BeforeRegister => {}
        Point::AfterRegister => {
            // Registered; the owner record can't be written.
            w.lose_register_ack = lost;
            w.record_down = true;
            let _ = confirm(&db, &mut w, &old, input.clone(), T0);
            w.record_down = false;
            if lost {
                // The lost registration reply leaves it at `registering`.
                assert!(w.records.is_empty());
            }
        }
        Point::AfterRecord => {
            w.lose_record_ack = lost;
            if !lost {
                // Recorded, then the approval never goes out.
                w.record_down = false;
            }
            w.approve_down = true;
            let _ = confirm(&db, &mut w, &old, input.clone(), T0);
            w.approve_down = false;
        }
        Point::AfterApprove => {
            w.lose_approve_ack = lost;
            w.grant_down = !lost;
            let _ = confirm(&db, &mut w, &old, input.clone(), T0);
            w.grant_down = false;
        }
    }
    block(phone_revoke(&mut fake(&db, &mut w), &old, T0)).unwrap();
    (db, w, old, new)
}

#[test]
fn only_an_approval_journaled_before_the_revocation_survives_it_and_stays_private() {
    for lost in [false, true] {
        for point in [
            Point::BeforeRegister,
            Point::AfterRegister,
            Point::AfterRecord,
            Point::AfterApprove,
        ] {
            let (db, mut w, old, new) = revoke_at(point, lost);
            let label = format!("{point:?} lost={lost}");
            let survived = matches!(point, Point::AfterApprove) && !lost;
            // The regranted phone never learns the old result, either way.
            let asked = block(phone_status(&mut fake(&db, &mut w), GROUP, &new, "op1", T0));
            assert_eq!(asked, Err(EARLIER_ACCESS), "{label}");
            if survived {
                // Approved under the original binding before the revocation:
                // finished, once, and it stays that binding's.
                assert_eq!(w.visible().len(), 1, "{label}");
                assert_eq!(
                    final_origin(&db, "bot-notes"),
                    [binding_of(&old)],
                    "{label}"
                );
            } else {
                // Never turned on, or turned off by the owner's removal.
                assert!(w.visible().is_empty(), "{label}");
                assert!(final_origin(&db, "bot-notes").is_empty(), "{label}");
            }
            // The regranted phone's own request for the same bot: one final
            // admission at most, under the new binding unless the old survived.
            let mut again = consent(&mut w, "op2");
            again.mousse_bot_id = "bot-notes".into();
            let queued = reserve(&db, &mut w, &new, &again, T0);
            if survived {
                assert_eq!(queued, Err(NOT_AVAILABLE), "{label}");
            } else {
                confirm(&db, &mut w, &new, again, T0).unwrap();
                assert_eq!(
                    final_origin(&db, "bot-notes"),
                    [binding_of(&new)],
                    "{label}"
                );
            }
            assert_eq!(w.visible().len(), 1, "{label}");
            let _ = old;
        }
    }
}

#[test]
fn an_unproven_approval_is_never_called_refused_while_unresolved() {
    // Approval sent, reply lost, and the server can't be reached to remove it.
    let db = db();
    let mut w = World::new();
    let old = granted(1, 0);
    let input = consent(&mut w, "op1");
    reserve(&db, &mut w, &old, &input, T0).unwrap();
    w.lose_approve_ack = true;
    let _ = confirm(&db, &mut w, &old, input, T0);
    w.remove_down = true;
    block(phone_revoke(&mut fake(&db, &mut w), &old, T0)).unwrap();
    let s = pstatus(&db, &mut w, &old, "op1", T0);
    assert_eq!(s["state"], "unknown", "{s}");
    assert!(final_origin(&db, "bot-notes").is_empty());
    // Once the removal goes through, it ends for good.
    w.remove_down = false;
    assert_eq!(pstatus(&db, &mut w, &old, "op1", T0)["state"], "refused");
    assert!(w.visible().is_empty());
}

#[test]
fn an_admitted_bot_is_placed_in_its_channel_once_after_commit() {
    let db = db();
    let mut w = World::new();
    let input = consent(&mut w, "op1");
    w.place_down = true;
    // Committed even while placement can't reach the server.
    let bot = run(&db, &mut w, input.clone()).unwrap();
    assert!(w.placed.is_empty());
    w.place_down = false;
    assert_eq!(run(&db, &mut w, input.clone()).unwrap(), bot);
    assert_eq!(w.placed, [(bot, input.channel_id.clone())]);
    // Placed once: a later retry doesn't place again.
    assert_eq!(run(&db, &mut w, input).unwrap(), bot);
    assert_eq!(w.placed.len(), 1);
}
