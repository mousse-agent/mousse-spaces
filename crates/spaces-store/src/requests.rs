//! Requests and passing (permissions plan §5, §6, §8): may a signed chain
//! go on, against the Group as it is now? See `spaces_core::wire::requests`
//! for the records. Draft, not activated.
//!
//! Everyone on the way must hold the right now: the asker and every person
//! who steered it hold the `answer` right of the first bot, and with every
//! pass the passing bot's owner joins them, and all of them must hold the
//! target's ability right. With no ability right saved nobody holds it. Only
//! abilities marked passable are passed. A request from a place not open to
//! the whole Group passes only with the asker's signed confirmation of the
//! exact input, bot and receivers.
//!
//! The server sees links, IDs and digests only; inputs and results travel
//! sealed between the bots, and pending requests live sealed in the asker's
//! owner stream (`owner.rs`).
use crate::{rights, Connection, Id, Principal, RemoteSession, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::{
    rights::{normalize_ids, MAX_NAMED, MAX_ROLES},
    wire::requests::{
        valid_ability, verify_chain, Chain, Check, Confirmation, Keys, Move, MAX_RECEIVERS,
    },
    Error::*,
    PublicKey,
};

/// Who may use one ability of one bot, and whether its results may be passed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbilityRight {
    /// Set only for fixed, structured results.
    pub passable: bool,
    pub everyone: bool,
    pub roles: Vec<Id>,
    pub people: Vec<Id>,
}

/// Why a chain may not go on. Every one of them is `access_denied` outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Bad signature, link, hop, repeat or record.
    Invalid,
    /// Someone on the way does not hold the right now.
    NoRight,
    /// The ability is not marked passable.
    NotPassable,
    /// A restricted origin without the asker's matching confirmation.
    NotConfirmed,
    /// A bot on the way is not active, or the store could not be read.
    Unavailable,
}

// Used by the ability-right editor, which is not wired to an op yet.
#[cfg_attr(not(test), allow(dead_code))]
fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS request_ability_rights (
            bot BLOB NOT NULL CHECK(length(bot)=16),
            ability TEXT NOT NULL CHECK(length(ability) BETWEEN 1 AND 32),
            passable INTEGER NOT NULL CHECK(passable IN (0,1)),
            everyone INTEGER NOT NULL CHECK(everyone IN (0,1)),
            PRIMARY KEY(bot,ability)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS request_ability_roles (
            bot BLOB NOT NULL CHECK(length(bot)=16),
            ability TEXT NOT NULL,
            role BLOB NOT NULL CHECK(length(role)=16),
            PRIMARY KEY(bot,ability,role)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS request_ability_people (
            bot BLOB NOT NULL CHECK(length(bot)=16),
            ability TEXT NOT NULL,
            member BLOB NOT NULL CHECK(length(member)=16),
            PRIMARY KEY(bot,ability,member)
         ) STRICT;",
    )?;
    Ok(())
}

fn exists(db: &Connection) -> Result<bool> {
    crate::bots::has_table(db, "request_ability_rights")
}

fn active_member(db: &Connection, member: Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM members WHERE id=? AND active)",
        [member],
        |r| r.get(0),
    )?)
}

fn active_bot(db: &Connection, bot: Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM active_bots WHERE id=?)",
        [bot],
        |r| r.get(0),
    )?)
}

#[cfg_attr(not(test), allow(dead_code))]
/// Save an ability right of an active bot. Every person in it must be an
/// active member. The caller decides who may save it.
pub(crate) fn set_ability_right(
    db: &Connection,
    bot: Id,
    ability: &str,
    right: &AbilityRight,
) -> Result<()> {
    if !valid_ability(ability) || !active_bot(db, bot)? {
        return Err(Denied.into());
    }
    let mut roles = right.roles.clone();
    let mut people = right.people.clone();
    normalize_ids(&mut roles, MAX_ROLES)?;
    normalize_ids(&mut people, MAX_NAMED)?;
    for m in &people {
        if !active_member(db, *m)? {
            return Err(Denied.into());
        }
    }
    tables(db)?;
    db.execute(
        "INSERT INTO request_ability_rights VALUES(?,?,?,?) ON CONFLICT(bot,ability)
         DO UPDATE SET passable=excluded.passable, everyone=excluded.everyone",
        params![bot, ability, right.passable, right.everyone],
    )?;
    db.execute(
        "DELETE FROM request_ability_roles WHERE bot=? AND ability=?",
        params![bot, ability],
    )?;
    db.execute(
        "DELETE FROM request_ability_people WHERE bot=? AND ability=?",
        params![bot, ability],
    )?;
    for role in &roles {
        db.execute(
            "INSERT INTO request_ability_roles VALUES(?,?,?)",
            params![bot, ability, role],
        )?;
    }
    for m in &people {
        db.execute(
            "INSERT INTO request_ability_people VALUES(?,?,?)",
            params![bot, ability, m],
        )?;
    }
    Ok(())
}

/// The saved right, or `None` when none was saved.
pub(crate) fn ability_right(
    db: &Connection,
    bot: Id,
    ability: &str,
) -> Result<Option<AbilityRight>> {
    if !exists(db)? {
        return Ok(None);
    }
    let head: Option<(bool, bool)> = db
        .query_row(
            "SELECT passable,everyone FROM request_ability_rights WHERE bot=? AND ability=?",
            params![bot, ability],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((passable, everyone)) = head else {
        return Ok(None);
    };
    let ids = |sql: &str| -> Result<Vec<Id>> {
        let mut q = db.prepare(sql)?;
        let rows = q.query_map(params![bot, ability], |r| r.get::<_, Id>(0))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    };
    Ok(Some(AbilityRight {
        passable,
        everyone,
        roles: ids(
            "SELECT role FROM request_ability_roles WHERE bot=? AND ability=? ORDER BY role",
        )?,
        people: ids(
            "SELECT member FROM request_ability_people WHERE bot=? AND ability=? ORDER BY member",
        )?,
    }))
}

/// Whether `member` may use `ability` of `bot` now. With no right saved,
/// nobody may.
pub(crate) fn may_use(db: &Connection, bot: Id, ability: &str, member: Id) -> Result<bool> {
    let Some(right) = ability_right(db, bot, ability)? else {
        return Ok(false);
    };
    if !active_member(db, member)? {
        return Ok(false);
    }
    if right.everyone || right.people.contains(&member) {
        return Ok(true);
    }
    if right.roles.is_empty() || !crate::bots::has_table(db, "role_members")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM request_ability_roles r JOIN role_members m ON m.role=r.role
         WHERE r.bot=? AND r.ability=? AND m.member=?)",
        params![bot, ability, member],
        |r| r.get(0),
    )?)
}

/// A member left: out of every ability right by name.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if exists(db)? {
        db.execute(
            "DELETE FROM request_ability_people WHERE member=?",
            [member],
        )?;
    }
    Ok(())
}

/// A bot was removed: its ability rights go with it.
pub(crate) fn forget_bot(db: &Connection, bot: Id) -> Result<()> {
    if exists(db)? {
        db.execute("DELETE FROM request_ability_roles WHERE bot=?", [bot])?;
        db.execute("DELETE FROM request_ability_people WHERE bot=?", [bot])?;
        db.execute("DELETE FROM request_ability_rights WHERE bot=?", [bot])?;
    }
    Ok(())
}

/// Keys as the Group holds them now. A read error gives no key: it refuses.
struct GroupKeys<'a>(&'a Connection);

impl Keys for GroupKeys<'_> {
    fn person(&self, member: Id) -> Vec<PublicKey> {
        let read = || -> Result<Vec<PublicKey>> {
            let mut q = self.0.prepare(
                "SELECT d.pub FROM devices d JOIN members m ON m.id=d.member_id
                 WHERE m.id=? AND m.active AND NOT d.revoked",
            )?;
            let rows = q.query_map([member], |r| r.get::<_, Vec<u8>>(0))?;
            Ok(rows
                .filter_map(|r| r.ok())
                .filter_map(|b| PublicKey::from_sec1(&b).ok())
                .collect())
        };
        read().unwrap_or_default()
    }
    fn bot(&self, bot: Id) -> Option<PublicKey> {
        self.0
            .query_row("SELECT pub FROM active_bots WHERE id=?", [bot], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .ok()
            .and_then(|b| PublicKey::from_sec1(&b).ok())
    }
}

/// Open to the whole Group: the general channel, or a channel every active
/// member is in. Anything else, a private conversation included, is
/// restricted.
fn open(db: &Connection, place: Id) -> Result<bool> {
    let channel: Option<bool> = db
        .query_row("SELECT is_general FROM channels WHERE id=?", [place], |r| {
            r.get(0)
        })
        .optional()?;
    match channel {
        None => Ok(false),
        Some(true) => Ok(true),
        Some(false) => Ok(db.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM members m WHERE m.active AND NOT EXISTS(
                SELECT 1 FROM channel_members c WHERE c.channel_id=? AND c.member_id=m.id))",
            [place],
            |r| r.get(0),
        )?),
    }
}

/// Whether a person can read the place: a steer from outside it is refused.
fn present(db: &Connection, place: Id, member: Id) -> Result<bool> {
    if !active_member(db, member)? {
        return Ok(false);
    }
    let general: Option<bool> = db
        .query_row("SELECT is_general FROM channels WHERE id=?", [place], |r| {
            r.get(0)
        })
        .optional()?;
    match general {
        Some(true) => Ok(true),
        Some(false) => Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM channel_members WHERE channel_id=? AND member_id=?)",
            params![place, member],
            |r| r.get(0),
        )?),
        None if crate::bots::has_table(db, "private_readers")? => Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM private_readers WHERE conversation=? AND member=?)",
            params![place, member],
            |r| r.get(0),
        )?),
        None => Ok(false),
    }
}

/// Who sees a pass to `bot`: its owner and the Group's owner, sorted.
pub(crate) fn receivers(db: &Connection, bot: Id) -> Result<Vec<Id>> {
    let owner: Id = db.query_row("SELECT owner FROM active_bots WHERE id=?", [bot], |r| {
        r.get(0)
    })?;
    let group_owner: Id = db.query_row(
        "SELECT id FROM members WHERE role='owner' AND active",
        [],
        |r| r.get(0),
    )?;
    let mut out = vec![owner, group_owner];
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn bot_owner(db: &Connection, bot: Id) -> Result<Option<Id>> {
    Ok(db
        .query_row("SELECT owner FROM active_bots WHERE id=?", [bot], |r| {
            r.get(0)
        })
        .optional()?)
}

/// May the chain in `req` go on now? Returns the verified chain.
pub(crate) fn check(
    db: &Connection,
    group: Id,
    req: &Check,
    now: u64,
) -> std::result::Result<Chain, Refusal> {
    check_inner(db, group, req, now).unwrap_or(Err(Refusal::Unavailable))
}

fn check_inner(
    db: &Connection,
    group: Id,
    req: &Check,
    now: u64,
) -> Result<std::result::Result<Chain, Refusal>> {
    use Refusal::*;
    let keys = GroupKeys(db);
    let Ok(chain) = verify_chain(&req.slip, &req.steps, &keys) else {
        return Ok(Err(Invalid));
    };
    let slip = &chain.slip;
    if slip.group != group {
        return Ok(Err(Invalid));
    }
    if !active_bot(db, slip.bot)? {
        return Ok(Err(Unavailable));
    }
    let asker_keys = keys.person(slip.asker);
    let mut confirmations = Vec::with_capacity(req.confirmations.len());
    for raw in &req.confirmations {
        let Some(c) = asker_keys
            .iter()
            .find_map(|k| Confirmation::verify(raw, *k).ok())
        else {
            return Ok(Err(Invalid));
        };
        confirmations.push(c);
    }
    // Who is on the way: the asker, then every person who steered.
    let mut actors = vec![slip.asker];
    for step in &chain.steps {
        if let Move::Steer { by } = step.action {
            if !present(db, slip.place, by)? {
                return Ok(Err(NoRight));
            }
            if !actors.contains(&by) {
                actors.push(by);
            }
        }
    }
    if !present(db, slip.place, slip.asker)? {
        return Ok(Err(NoRight));
    }
    for a in &actors {
        if !rights::may_ask(db, slip.bot, *a)? {
            return Ok(Err(NoRight));
        }
    }
    let restricted = !open(db, slip.place)?;
    let mut current = slip.bot;
    for (index, step) in chain.steps.iter().enumerate() {
        let Move::Pass { to, ability, .. } = &step.action else {
            continue;
        };
        if !active_bot(db, *to)? {
            return Ok(Err(Unavailable));
        }
        let Some(right) = ability_right(db, *to, ability)? else {
            return Ok(Err(NoRight));
        };
        if !right.passable {
            return Ok(Err(NotPassable));
        }
        let Some(owner) = bot_owner(db, current)? else {
            return Ok(Err(Unavailable));
        };
        if !actors.contains(&owner) {
            actors.push(owner);
        }
        for a in &actors {
            if !may_use(db, *to, ability, *a)? {
                return Ok(Err(NoRight));
            }
        }
        if restricted {
            let receivers = receivers(db, *to)?;
            if receivers.len() > MAX_RECEIVERS
                || !confirmations
                    .iter()
                    .any(|c| c.covers(&chain, index, &receivers, now))
            {
                return Ok(Err(NotConfirmed));
            }
        }
        current = *to;
    }
    Ok(Ok(chain))
}

/// Only the asker, or a bot the request is with or was passed to.
fn on_the_way(actor: &Principal, chain: &Chain) -> bool {
    match actor {
        Principal::Person { id, .. } => *id == chain.slip.asker,
        Principal::Bot(b) => {
            *b == chain.slip.bot
                || chain
                    .steps
                    .iter()
                    .any(|s| matches!(&s.action, Move::Pass { to, .. } if to == b))
        }
    }
}

impl Session<'_> {
    /// `requests.check`: refuse unless the chain may go on now. Nothing is
    /// stored. `now` is the server's clock in milliseconds.
    pub fn requests_check(&self, req: &Check, now: u64) -> Result<()> {
        let group = self.group;
        self.transaction(Deferred, |db, actor| match check(db, group, req, now) {
            Ok(chain) if on_the_way(&actor, &chain) => Ok(()),
            _ => Err(Denied.into()),
        })
    }
}

impl RemoteSession<'_> {
    pub fn requests_check(&self, req: &Check, now: u64) -> Result<()> {
        self.0.requests_check(req, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Service, SoftwareKey};
    use spaces_core::{
        rights::AnswerRight,
        wire::requests::{link, resource, Datum, Field, Slip, Step, Values},
        Command,
    };

    const NOW: u64 = 10_000;

    struct Fixture {
        _dir: tempfile::TempDir,
        service: Service,
        group: Id,
        ada: Id,
        bob: Id,
        ada_key: SoftwareKey,
        bob_key: SoftwareKey,
        general: Id,
        /// A channel only Ada is in: restricted.
        side: Id,
    }

    fn bot_key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[0x40 + n; 32]).unwrap()
    }
    fn bot(n: u8) -> Id {
        [0x40 + n; 16]
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let ada_key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let bob_key = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let mut service = Service::open(dir.path()).unwrap();
        let g = service.create(&ada_key, [1; 16], "Atlas", "Ada").unwrap();
        let bob = service
            .session(g.group, &ada_key)
            .unwrap()
            .apply(
                [2; 16],
                1,
                Command::Admit {
                    display: "Bob".into(),
                    key: bob_key.public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        let side = [9; 16];
        let (ada, general) = service
            .with(g.group, |db| {
                let runner: Id =
                    db.query_row("SELECT id FROM devices WHERE member_id=?", [g.owner], |r| {
                        r.get(0)
                    })?;
                for n in 1..=4u8 {
                    db.execute(
                        "INSERT INTO bots(id,name,pub,owner,runner) VALUES(?,?,?,?,?)",
                        params![
                            bot(n),
                            format!("bot{n}"),
                            bot_key(n).public_key().as_bytes().as_slice(),
                            g.owner,
                            runner
                        ],
                    )?;
                }
                db.execute(
                    "INSERT INTO channels(id,name,is_general,creator) VALUES(?,'side',0,?)",
                    params![side, g.owner],
                )?;
                db.execute(
                    "INSERT INTO channel_members VALUES(?,?)",
                    params![side, g.owner],
                )?;
                let general: Id =
                    db.query_row("SELECT id FROM channels WHERE is_general", [], |r| r.get(0))?;
                let everyone = AnswerRight {
                    everyone: true,
                    ..Default::default()
                };
                for n in 1..=4u8 {
                    rights::set_answer_right(db, bot(n), &everyone)?;
                    set_ability_right(
                        db,
                        bot(n),
                        "free_busy",
                        &AbilityRight {
                            passable: true,
                            everyone: true,
                            ..Default::default()
                        },
                    )?;
                }
                Ok((g.owner, general))
            })
            .unwrap();
        Fixture {
            _dir: dir,
            service,
            group: g.group,
            ada,
            bob,
            ada_key,
            bob_key,
            general,
            side,
        }
    }

    fn input() -> Values {
        Values(vec![Field {
            slot: 1,
            datum: Datum::Time(5),
        }])
    }

    impl Fixture {
        fn slip(&self, place: Id) -> Vec<u8> {
            Slip {
                group: self.group,
                request: [7; 16],
                asker: self.ada,
                bot: bot(1),
                place,
                question: [8; 16],
                at: 1,
            }
            .signed_with(&self.ada_key)
            .unwrap()
        }
        fn pass(&self, prev: &[u8], from: u8, to: u8, ability: &str) -> Vec<u8> {
            let res = resource("cal");
            Step {
                group: self.group,
                request: [7; 16],
                previous: link(prev),
                action: Move::Pass {
                    from: bot(from),
                    to: bot(to),
                    ability: ability.into(),
                    resource: res,
                    input: input().digest(self.group, [7; 16], ability, &res),
                },
            }
            .signed_with(&bot_key(from))
            .unwrap()
        }
        fn check(&self, req: &Check) -> std::result::Result<Chain, Refusal> {
            self.service
                .with(self.group, |db| Ok(check(db, self.group, req, NOW)))
                .unwrap()
        }
        fn confirm(&self, chain_req: &Check, index: usize, to: u8, values: &Values) -> Vec<u8> {
            let chain = self
                .service
                .with(self.group, |db| {
                    Ok(verify_chain(&chain_req.slip, &chain_req.steps, &GroupKeys(db)).unwrap())
                })
                .unwrap();
            let res = resource("cal");
            let receivers = self
                .service
                .with(self.group, |db| receivers(db, bot(to)))
                .unwrap();
            Confirmation {
                group: self.group,
                request: [7; 16],
                step: chain.steps[index].previous,
                bot: bot(to),
                ability: "free_busy".into(),
                resource: res,
                input: values.digest(self.group, [7; 16], "free_busy", &res),
                receivers,
                expires: NOW + 1,
            }
            .signed_with(&self.ada_key)
            .unwrap()
        }
    }

    #[test]
    fn an_open_origin_passes_without_confirmation_within_two_hops() {
        let f = fixture();
        let s = f.slip(f.general);
        let p1 = f.pass(&s, 1, 2, "free_busy");
        let p2 = f.pass(&p1, 2, 3, "free_busy");
        let req = Check {
            slip: s.clone(),
            steps: vec![p1.clone(), p2.clone()],
            confirmations: vec![],
        };
        assert!(f.check(&req).is_ok());
        let p3 = f.pass(&p2, 3, 4, "free_busy");
        let three = Check {
            slip: s,
            steps: vec![p1, p2, p3],
            confirmations: vec![],
        };
        assert_eq!(f.check(&three).unwrap_err(), Refusal::Invalid);
    }

    #[test]
    fn the_same_bot_twice_is_refused() {
        let f = fixture();
        let s = f.slip(f.general);
        let p1 = f.pass(&s, 1, 2, "free_busy");
        let back = f.pass(&p1, 2, 1, "free_busy");
        let req = Check {
            slip: s,
            steps: vec![p1, back],
            confirmations: vec![],
        };
        assert_eq!(f.check(&req).unwrap_err(), Refusal::Invalid);
    }

    #[test]
    fn a_missing_right_on_any_person_refuses() {
        let f = fixture();
        let s = f.slip(f.general);
        let p1 = f.pass(&s, 1, 2, "free_busy");
        let req = Check {
            slip: s.clone(),
            steps: vec![p1.clone()],
            confirmations: vec![],
        };
        // An ability with no right saved: nobody holds it.
        let other = Check {
            slip: s.clone(),
            steps: vec![f.pass(&s, 1, 2, "create_event")],
            confirmations: vec![],
        };
        assert_eq!(f.check(&other).unwrap_err(), Refusal::NoRight);
        // Bob steers; the target's right names only Ada.
        let steer = Step {
            group: f.group,
            request: [7; 16],
            previous: link(&s),
            action: Move::Steer { by: f.bob },
        }
        .signed_with(&f.bob_key)
        .unwrap();
        let p1b = f.pass(&steer, 1, 2, "free_busy");
        let steered = Check {
            slip: s,
            steps: vec![steer, p1b],
            confirmations: vec![],
        };
        assert!(f.check(&steered).is_ok());
        f.service
            .with(f.group, |db| {
                set_ability_right(
                    db,
                    bot(2),
                    "free_busy",
                    &AbilityRight {
                        passable: true,
                        people: vec![f.ada],
                        ..Default::default()
                    },
                )
            })
            .unwrap();
        assert!(f.check(&req).is_ok());
        assert_eq!(f.check(&steered).unwrap_err(), Refusal::NoRight);
        // The asker without the first bot's answer right.
        f.service
            .with(f.group, |db| {
                rights::set_answer_right(
                    db,
                    bot(1),
                    &AnswerRight {
                        people: vec![f.bob],
                        ..Default::default()
                    },
                )
            })
            .unwrap();
        assert_eq!(f.check(&req).unwrap_err(), Refusal::NoRight);
    }

    #[test]
    fn a_non_passable_ability_is_refused() {
        let f = fixture();
        f.service
            .with(f.group, |db| {
                set_ability_right(
                    db,
                    bot(2),
                    "free_busy",
                    &AbilityRight {
                        passable: false,
                        everyone: true,
                        ..Default::default()
                    },
                )
            })
            .unwrap();
        let s = f.slip(f.general);
        let req = Check {
            steps: vec![f.pass(&s, 1, 2, "free_busy")],
            slip: s,
            confirmations: vec![],
        };
        assert_eq!(f.check(&req).unwrap_err(), Refusal::NotPassable);
    }

    #[test]
    fn a_restricted_origin_needs_the_exact_confirmation() {
        let f = fixture();
        let s = f.slip(f.side);
        let p1 = f.pass(&s, 1, 2, "free_busy");
        let bare = Check {
            slip: s,
            steps: vec![p1],
            confirmations: vec![],
        };
        assert_eq!(f.check(&bare).unwrap_err(), Refusal::NotConfirmed);
        let yes = f.confirm(&bare, 0, 2, &input());
        let confirmed = Check {
            confirmations: vec![yes],
            ..bare.clone()
        };
        assert!(f.check(&confirmed).is_ok());
        // A confirmation of another input does not cover this pass.
        let other = Values(vec![Field {
            slot: 1,
            datum: Datum::Time(6),
        }]);
        let wrong = Check {
            confirmations: vec![f.confirm(&bare, 0, 2, &other)],
            ..bare.clone()
        };
        assert_eq!(f.check(&wrong).unwrap_err(), Refusal::NotConfirmed);
        // Nor one signed by someone other than the asker.
        let mut by_bob =
            Confirmation::verify(&f.confirm(&bare, 0, 2, &input()), f.ada_key.public_key())
                .unwrap();
        by_bob.expires = NOW + 1;
        let forged = Check {
            confirmations: vec![by_bob.signed_with(&f.bob_key).unwrap()],
            ..bare
        };
        assert_eq!(f.check(&forged).unwrap_err(), Refusal::Invalid);
    }
}
