//! Receipt-backed publication of an approval card (permissions plan §3, §7).
//! See `spaces_core::wire::approvals` for the frame and what it binds.
//!
//! Only the bot itself publishes, under its owner, and only what its owner
//! allowed: an owner-stream entry with an approval effect, confirmed by the
//! keeper, whose intent is the publication's. The conversation must still be
//! at the epoch and readers the owner saw, and the allowance unexpired. The
//! keeper commits the send before anything is stored (the owner-stream
//! [`Confirm`] hook, `gate::confirm_for(group)`); then the
//! reply goes in as an ordinary private reply under the publication's one ID,
//! which the private store never takes twice. A lost answer is looked up by
//! that ID.
//!
//! A publication is reserved (confirmed, not yet sent), sent, or void (the
//! readers moved on between confirmation and sending: it never goes out).
use crate::owner::{Commit, Confirm, ConfirmError};
use crate::{Connection, Id, Principal, RemoteSession, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::{
    wire::{
        approvals::{Publication, Published, Sent, NO_FILES},
        Hash, Message,
    },
    Error::*,
};

const RESERVED: i64 = 0;
const SENT: i64 = 1;
const VOID: i64 = 2;

/// What the keeper commits for a publication, through the same hook as
/// owner-stream effects: its ID as the entry (the keeper's message ID), its
/// intent as content, the conversation as the stream. The same publication
/// again returns the first receipt.
fn commit_of(group: Id, p: &Publication, intent: Hash) -> Commit {
    Commit {
        group,
        owner: p.owner,
        stream: p.conversation,
        intent,
        entry: p.id,
        content: intent,
    }
}

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS approval_publications (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            owner BLOB NOT NULL CHECK(length(owner)=16),
            bot BLOB NOT NULL CHECK(length(bot)=16),
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            intent BLOB NOT NULL CHECK(length(intent)=32),
            receipt BLOB NOT NULL,
            state INTEGER NOT NULL CHECK(state IN (0,1,2)),
            seq INTEGER CHECK((seq IS NULL)=(state<>1))
         ) STRICT;",
    )?;
    Ok(())
}

fn exists(db: &Connection) -> Result<bool> {
    crate::bots::has_table(db, "approval_publications")
}

fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| crate::Error::Invalid)
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}

/// The active bot's owner.
fn bot_owner(db: &Connection, bot: Id) -> Result<Option<Id>> {
    Ok(db
        .query_row("SELECT owner FROM active_bots WHERE id=?", [bot], |r| {
            r.get(0)
        })
        .optional()?)
}

/// Whether `actor` may ask after `owner`'s publications: their own
/// device, or one of their active bots.
fn speaks_for(db: &Connection, actor: &Principal, owner: Id) -> Result<bool> {
    Ok(match actor {
        Principal::Person { id, .. } => *id == owner,
        Principal::Bot(bot) => bot_owner(db, *bot)? == Some(owner),
    })
}

/// The owner allowed exactly this: a keeper-confirmed effect entry under
/// this intent in their own stream.
fn allowed(db: &Connection, owner: Id, intent: &Hash) -> Result<bool> {
    if !crate::bots::has_table(db, "owner_entries")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM owner_entries
         WHERE owner=? AND intent=? AND effect=1 AND receipt IS NOT NULL)",
        params![owner, intent],
        |r| r.get(0),
    )?)
}

/// The conversation is at `epoch`, `bot` is in it and `readers` are exactly
/// its readers now.
fn current(db: &Connection, p: &Publication) -> Result<bool> {
    if !crate::bots::has_table(db, "private_conversations")? {
        return Ok(false);
    }
    let epoch: Option<i64> = db
        .query_row(
            "SELECT epoch FROM private_conversations WHERE id=?",
            [p.conversation],
            |r| r.get(0),
        )
        .optional()?;
    if epoch != Some(integer(p.epoch)?) {
        return Ok(false);
    }
    let inside: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM private_bots WHERE conversation=? AND bot=?)",
        params![p.conversation, p.bot],
        |r| r.get(0),
    )?;
    let mut q =
        db.prepare("SELECT member FROM private_readers WHERE conversation=? ORDER BY member")?;
    let readers = q
        .query_map([p.conversation], |r| r.get::<_, Id>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(inside && readers == p.readers)
}

fn stored(db: &Connection, id: Id) -> Result<Option<(Hash, i64, Option<i64>, Vec<u8>)>> {
    if !exists(db)? {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT intent,state,seq,receipt FROM approval_publications WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?)
}

/// What the first step decided.
enum Step {
    Done(Published),
    /// Confirmed and reserved: send it now.
    Send(Vec<u8>),
}

impl Session<'_> {
    /// Publish an allowed reply under its one ID. Only the bot named, under
    /// its owner. The same bytes again answer as the first time; other bytes
    /// under the same ID conflict.
    pub fn approval_publish(
        &self,
        p: &Publication,
        confirm: Option<&mut dyn Confirm>,
        now: u64,
    ) -> Result<Published> {
        let intent = p.intent();
        let step = self.transaction(Immediate, |db, actor| {
            let Principal::Bot(bot) = actor else {
                return Err(Denied.into());
            };
            if bot != p.bot || bot_owner(db, bot)? != Some(p.owner) {
                return Err(Denied.into());
            }
            let (m, _) = Message::verify(&p.signed).map_err(|_| Denied)?;
            if m.id != p.id
                || m.group != self.group
                || m.channel != p.conversation
                || m.author != self.key
                || m.member != p.owner
            {
                return Err(Denied.into());
            }
            if let Some((first, state, seq, receipt)) = stored(db, p.id)? {
                if first != intent {
                    return Err(Conflict.into());
                }
                return Ok(match state {
                    SENT => Step::Done(Published::Sent(Sent {
                        seq: counter(seq.ok_or(crate::Error::Invalid)?)?,
                        receipt,
                    })),
                    VOID => Step::Done(Published::Stale),
                    _ if now >= p.expires => Step::Done(Published::Expired),
                    _ => Step::Send(receipt),
                });
            }
            if now >= p.expires || now < p.issued {
                return Ok(Step::Done(Published::Expired));
            }
            if p.files != NO_FILES {
                // File bytes are not carried yet; never publish words without them.
                return Err(Limit.into());
            }
            if !allowed(db, p.owner, &intent)? {
                return Err(Denied.into());
            }
            if !current(db, p)? {
                return Ok(Step::Done(Published::Stale));
            }
            let Some(confirm) = confirm else {
                return Ok(Step::Done(Published::Unconfirmed));
            };
            let receipt = match confirm.confirm(&commit_of(self.group, p, intent)) {
                Ok(r) => r,
                Err(ConfirmError::Unavailable) => return Ok(Step::Done(Published::Unconfirmed)),
                Err(ConfirmError::Conflict) => return Err(Conflict.into()),
            };
            tables(db)?;
            db.execute(
                "INSERT INTO approval_publications VALUES(?,?,?,?,?,?,?,?,NULL)",
                params![
                    p.id,
                    p.owner,
                    p.bot,
                    p.conversation,
                    integer(p.epoch)?,
                    intent,
                    receipt,
                    RESERVED
                ],
            )?;
            Ok(Step::Send(receipt))
        })?;
        let receipt = match step {
            Step::Done(out) => return Ok(out),
            Step::Send(receipt) => receipt,
        };
        // Its own transaction: a private reply under the one ID, which the
        // private store answers the same way when it already holds it.
        let settle = |state: i64, seq: Option<i64>| {
            self.transaction(Immediate, |db, _| {
                db.execute(
                    "UPDATE approval_publications SET state=?,seq=? WHERE id=? AND state=?",
                    params![state, seq, p.id, RESERVED],
                )?;
                Ok(())
            })
        };
        match self.private_send_at(p.conversation, p.epoch, &p.signed, now) {
            Ok(seq) => {
                settle(SENT, Some(integer(seq)?))?;
                Ok(Published::Sent(Sent { seq, receipt }))
            }
            Err(crate::Error::ReadersChanged) => {
                settle(VOID, None)?;
                Ok(Published::Stale)
            }
            // Still reserved: a retry sends the same bytes under the same ID.
            Err(e) => Err(e),
        }
    }

    /// Whether `id` went out. Only the owner's devices and bots may ask; to
    /// them an ID of another owner is absent.
    pub fn approval_lookup(&self, id: Id, owner: Id) -> Result<Option<Sent>> {
        self.transaction(Deferred, |db, actor| {
            if !speaks_for(db, &actor, owner)? {
                return Err(Denied.into());
            }
            if !exists(db)? {
                return Ok(None);
            }
            let row = db
                .query_row(
                    "SELECT seq,receipt FROM approval_publications WHERE id=? AND owner=? AND state=?",
                    params![id, owner, SENT],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
                )
                .optional()?;
            row.map(|(seq, receipt)| {
                Ok(Sent {
                    seq: counter(seq)?,
                    receipt,
                })
            })
            .transpose()
        })
    }
}

impl RemoteSession<'_> {
    pub fn approval_publish(
        &self,
        p: &Publication,
        confirm: Option<&mut dyn Confirm>,
        now: u64,
    ) -> Result<Published> {
        self.0.approval_publish(p, confirm, now)
    }
    pub fn approval_lookup(&self, id: Id, owner: Id) -> Result<Option<Sent>> {
        self.0.approval_lookup(id, owner)
    }
}

/// A member left: their publications' bookkeeping goes with them. What was
/// sent stays in the conversation like any reply.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if exists(db)? {
        db.execute("DELETE FROM approval_publications WHERE owner=?", [member])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private::EpochKey;
    use crate::{Error, Service, SoftwareKey};
    use spaces_core::wire::{approvals::DAY_MS, owner::Append};
    use spaces_core::Command;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    struct Fixture {
        _root: tempfile::TempDir,
        store: Service,
        group: Id,
        owner: Id,
        bob: Id,
        bot: Id,
        conv: Id,
    }

    /// Mina owns the Group and a bot; Bob is a member. A private
    /// conversation of Mina's with her bot, epoch 1.
    fn fixture() -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let mina = store.session(g.group, &key(1)).unwrap();
        let bob = mina
            .apply(
                [2; 16],
                1,
                Command::Admit {
                    display: "Bob".into(),
                    key: key(2).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        let bot = mina
            .apply(
                [3; 16],
                2,
                Command::RegisterBot {
                    name: "Helper".into(),
                    key: key(9).public_key(),
                },
            )
            .unwrap()
            .id;
        let msg = |channel: Id, id: u8| {
            Message {
                group: g.group,
                channel,
                id: [id; 16],
                member: g.owner,
                author: key(1).public_key(),
                created: 1,
                text: "sealed".into(),
            }
            .signed(&key(1))
            .unwrap()
        };
        mina.send_with(&msg(g.general, 1), None, 1).unwrap();
        let conv = [9; 16];
        let sealed = EpochKey {
            readers: vec![g.owner],
            bots: vec![bot],
            record: vec![1],
        };
        mina.private_start(conv, g.general, Some([1; 16]), &[], &msg(conv, 2), &sealed)
            .unwrap();
        drop(mina);
        Fixture {
            _root: root,
            store,
            group: g.group,
            owner: g.owner,
            bob,
            bot,
            conv,
        }
    }

    impl Fixture {
        fn publication(&self, id: u8) -> Publication {
            let signed = Message {
                group: self.group,
                channel: self.conv,
                id: [id; 16],
                member: self.owner,
                author: key(9).public_key(),
                created: 2,
                text: "c2VhbGVk".into(),
            }
            .signed(&key(9))
            .unwrap();
            Publication {
                id: [id; 16],
                owner: self.owner,
                bot: self.bot,
                conversation: self.conv,
                epoch: 1,
                readers: vec![self.owner],
                signed,
                files: NO_FILES,
                consent: [5; 32],
                issued: 1_000,
                expires: 1_000 + DAY_MS,
                repeat: None,
            }
        }

        /// Mina's device records the confirmed allowance of `p`.
        fn allow(&self, p: &Publication) {
            struct Keeper;
            impl crate::owner::Confirm for Keeper {
                fn confirm(
                    &mut self,
                    c: &crate::owner::Commit,
                ) -> std::result::Result<Vec<u8>, ConfirmError> {
                    Ok(c.content.to_vec())
                }
            }
            let s = self.store.session(self.group, &key(1)).unwrap();
            let stream = [7; 16];
            let append = Append {
                owner: self.owner,
                stream,
                expected: s.owner_current(self.owner, stream).unwrap().head,
                intent: p.intent(),
                sealed: vec![1; 8],
                effect: true,
            };
            s.owner_append(&append, Some(&mut Keeper)).unwrap();
        }
    }

    struct Keeper {
        calls: usize,
        up: bool,
    }

    impl Confirm for Keeper {
        fn confirm(&mut self, c: &Commit) -> std::result::Result<Vec<u8>, ConfirmError> {
            self.calls += 1;
            if !self.up {
                return Err(ConfirmError::Unavailable);
            }
            // A publication is committed under its own ID, its intent as content.
            assert_eq!(c.content, c.intent);
            Ok(c.content.to_vec())
        }
    }

    fn denied<T: std::fmt::Debug>(r: Result<T>) {
        assert!(matches!(r, Err(Error::Policy(Denied))), "{r:?}");
    }

    #[test]
    fn a_retry_never_publishes_twice() {
        let f = fixture();
        let bot = f.store.session(f.group, &key(9)).unwrap();
        let p = f.publication(20);
        f.allow(&p);
        let mut keeper = Keeper { calls: 0, up: true };
        let Published::Sent(first) = bot.approval_publish(&p, Some(&mut keeper), 2_000).unwrap()
        else {
            panic!("not sent");
        };
        // The answer was lost: the same bytes again, and a lookup.
        let again = bot.approval_publish(&p, Some(&mut keeper), 3_000).unwrap();
        assert_eq!(again, Published::Sent(first.clone()));
        assert_eq!(keeper.calls, 1);
        let mina = f.store.session(f.group, &key(1)).unwrap();
        assert_eq!(mina.approval_lookup(p.id, f.owner).unwrap(), Some(first));
        let replies = mina.private_open(f.conv, 0).unwrap().entries;
        assert_eq!(replies.iter().filter(|e| e.signed == p.signed).count(), 1);
        // Other bytes under the same ID conflict.
        let mut other = f.publication(20);
        other.expires -= 1;
        assert!(matches!(
            bot.approval_publish(&other, Some(&mut keeper), 3_000),
            Err(Error::Policy(Conflict))
        ));
    }

    #[test]
    fn nothing_goes_out_unconfirmed_unallowed_stale_or_expired() {
        let f = fixture();
        let bot = f.store.session(f.group, &key(9)).unwrap();
        let mina = f.store.session(f.group, &key(1)).unwrap();
        let p = f.publication(21);
        // No allowance in the owner's stream.
        denied(bot.approval_publish(&p, Some(&mut Keeper { calls: 0, up: true }), 2_000));
        f.allow(&p);
        // The keeper does not answer, or none is configured.
        let mut down = Keeper {
            calls: 0,
            up: false,
        };
        assert_eq!(
            bot.approval_publish(&p, Some(&mut down), 2_000).unwrap(),
            Published::Unconfirmed
        );
        assert_eq!(
            bot.approval_publish(&p, None, 2_000).unwrap(),
            Published::Unconfirmed
        );
        // Past its expiry.
        let mut up = Keeper { calls: 0, up: true };
        assert_eq!(
            bot.approval_publish(&p, Some(&mut up), p.expires).unwrap(),
            Published::Expired
        );
        // Readers the owner did not see.
        let mut wider = f.publication(22);
        wider.readers = vec![f.owner, f.bob];
        wider.readers.sort_unstable();
        f.allow(&wider);
        assert_eq!(
            bot.approval_publish(&wider, Some(&mut up), 2_000).unwrap(),
            Published::Stale
        );
        assert_eq!(up.calls, 0);
        assert_eq!(mina.approval_lookup(p.id, f.owner).unwrap(), None);
    }

    #[test]
    fn nobody_else_publishes_or_looks_up() {
        let f = fixture();
        let p = f.publication(23);
        f.allow(&p);
        let mut keeper = Keeper { calls: 0, up: true };
        // The owner's own device is not the bot, and Bob is neither.
        let mina = f.store.session(f.group, &key(1)).unwrap();
        let bob = f.store.session(f.group, &key(2)).unwrap();
        denied(mina.approval_publish(&p, Some(&mut keeper), 2_000));
        denied(bob.approval_publish(&p, Some(&mut keeper), 2_000));
        denied(bob.approval_lookup(p.id, f.owner));
        // Asking under his own name tells Bob nothing of Mina's.
        let bot = f.store.session(f.group, &key(9)).unwrap();
        bot.approval_publish(&p, Some(&mut keeper), 2_000).unwrap();
        assert_eq!(bob.approval_lookup(p.id, f.bob).unwrap(), None);
        assert_eq!(keeper.calls, 1);
    }
}
