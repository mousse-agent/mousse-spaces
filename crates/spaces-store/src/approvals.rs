//! Receipt-backed publication of an approval card (permissions plan §3, §7).
//! See `spaces_core::wire::approvals` for the frame and what it binds.
//!
//! Only the bot itself publishes, under its owner, and only what its owner
//! allowed: an owner-stream entry with an approval effect, confirmed by the
//! keeper, whose intent is the publication's. The conversation must still be
//! at the epoch and readers the owner saw, and the allowance unexpired. The
//! keeper then commits it as a restricted send to EVERY reader the
//! conversation has at that epoch ([`Release`], `gate::confirm_for(group)`),
//! and it is stored only when the receipt names exactly those readers. The
//! owner's own journal receipt (readers: the owner alone) is consent, never
//! a release: it does not count for a delivery to anyone else. Then the
//! reply goes in as an ordinary private reply under the publication's one
//! ID, which the private store never takes twice. A lost answer is looked
//! up by that ID; the same bytes again answer with the first receipt.
//!
//! A publication is reserved (released, not yet sent), sent, or void (the
//! readers moved on between release and sending: it never goes out, and
//! asking again is `readers_changed`).
use crate::owner::ConfirmError;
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

/// What the keeper commits for a publication: a restricted send with its ID
/// as the message, its intent (which binds the epoch, readers and bytes) as
/// content, and every reader of the conversation at that epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub group: Id,
    pub message: Id,
    pub content: Hash,
    pub epoch: u64,
    /// Member IDs, sorted: their memberships in the keeper's log.
    pub readers: Vec<Id>,
    /// Bot IDs, sorted: the conversation's bots at `epoch`. A local
    /// receipt names them; a keeper's doesn't.
    pub bots: Vec<Id>,
    /// The Group's store revision the release was decided at.
    pub revision: u64,
}

/// Commits a [`Release`] with the keeper (`commit_send`), checked against
/// the keeper's key. The same release again returns the first receipt.
pub trait Releaser {
    /// The encoded `wire::owner::KeeperReceipt`.
    fn release(&mut self, r: &Release) -> std::result::Result<Vec<u8>, ConfirmError>;
}

/// The receipt is a release of exactly this publication to exactly its
/// readers (and, locally, bots), by the Group's own authority. Anything
/// narrower, such as the owner's journal receipt, is not.
fn binds(db: &Connection, receipt: &[u8], r: &Release) -> Result<bool> {
    crate::genesis::vouches(
        db,
        r.group,
        receipt,
        r.message,
        Some(&r.content),
        &r.readers,
        &r.bots,
        r.epoch,
    )
}

/// The conversation's bots, sorted.
fn bots_now(db: &Connection, conversation: Id) -> Result<Vec<Id>> {
    let mut q = db.prepare("SELECT bot FROM private_bots WHERE conversation=? ORDER BY bot")?;
    let bots = q
        .query_map([conversation], |r| r.get::<_, Id>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(bots)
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

/// The conversation's readers now, if it is at `p.epoch` with `p.bot` in it.
fn readers_now(db: &Connection, p: &Publication) -> Result<Option<Vec<Id>>> {
    if !crate::bots::has_table(db, "private_conversations")? {
        return Ok(None);
    }
    let epoch: Option<i64> = db
        .query_row(
            "SELECT epoch FROM private_conversations WHERE id=?",
            [p.conversation],
            |r| r.get(0),
        )
        .optional()?;
    if epoch != Some(integer(p.epoch)?) {
        return Ok(None);
    }
    let inside: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM private_bots WHERE conversation=? AND bot=?)",
        params![p.conversation, p.bot],
        |r| r.get(0),
    )?;
    if !inside {
        return Ok(None);
    }
    let mut q =
        db.prepare("SELECT member FROM private_readers WHERE conversation=? ORDER BY member")?;
    let readers = q
        .query_map([p.conversation], |r| r.get::<_, Id>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Some(readers))
}

/// A stored publication: its intent, issued and expiry times, and its bytes.
type Stored = (Hash, i64, Option<i64>, Vec<u8>);

fn stored(db: &Connection, id: Id) -> Result<Option<Stored>> {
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
    /// Released and reserved: send it now.
    Send(Vec<u8>),
    /// Readers moved on: nothing goes out (`readers_changed`).
    Refused,
}

impl Session<'_> {
    /// Publish an allowed reply under its one ID. Only the bot named, under
    /// its owner, and only with a keeper receipt naming every reader the
    /// conversation has at the publication's epoch. The same bytes again
    /// answer as the first time; other bytes under the same ID conflict.
    pub fn approval_publish(
        &self,
        p: &Publication,
        releaser: Option<&mut dyn Releaser>,
        now: u64,
    ) -> Result<Published> {
        let intent = p.intent();
        let release = |db: &Connection, readers: Vec<Id>| -> Result<Release> {
            Ok(Release {
                group: self.group,
                message: p.id,
                content: intent,
                epoch: p.epoch,
                readers,
                bots: bots_now(db, p.conversation)?,
                revision: crate::view::revision(db)?,
            })
        };
        let void = |db: &Connection| -> Result<()> {
            db.execute(
                "UPDATE approval_publications SET state=? WHERE id=? AND state=?",
                params![VOID, p.id, RESERVED],
            )?;
            Ok(())
        };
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
                    VOID => Step::Refused,
                    _ if now >= p.expires => Step::Done(Published::Expired),
                    _ => {
                        // Released before: still to exactly the readers now?
                        let current = readers_now(db, p)?;
                        let still = match current {
                            Some(r) => binds(db, &receipt, &release(db, r)?)?,
                            None => false,
                        };
                        if still {
                            Step::Send(receipt)
                        } else {
                            void(db)?;
                            Step::Refused
                        }
                    }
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
            // The readers the owner saw are the readers now, at this epoch.
            let Some(readers) = readers_now(db, p)?.filter(|r| *r == p.readers) else {
                return Ok(Step::Refused);
            };
            let Some(releaser) = releaser else {
                return Ok(Step::Done(Published::Unconfirmed));
            };
            let wanted = release(db, readers)?;
            let receipt = match releaser.release(&wanted) {
                Ok(r) => r,
                Err(ConfirmError::Unavailable) => return Ok(Step::Done(Published::Unconfirmed)),
                Err(ConfirmError::Conflict) => return Err(Conflict.into()),
            };
            if !binds(db, &receipt, &wanted)? {
                // A receipt for fewer or other readers releases nothing.
                return Ok(Step::Refused);
            }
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
            Step::Refused => return Err(crate::Error::ReadersChanged),
            Step::Send(receipt) => receipt,
        };
        // Its own transaction: a private reply under the one ID, which the
        // private store answers the same way when it already holds it, and
        // refuses under an epoch that is no longer current.
        let settle = |state: i64, seq: Option<i64>| {
            self.transaction(Immediate, |db, _| {
                db.execute(
                    "UPDATE approval_publications SET state=?,seq=? WHERE id=? AND state=?",
                    params![state, seq, p.id, RESERVED],
                )?;
                Ok(())
            })
        };
        match self.private_send_released(p.conversation, p.epoch, &p.signed, &receipt, now) {
            Ok(seq) => {
                settle(SENT, Some(integer(seq)?))?;
                Ok(Published::Sent(Sent { seq, receipt }))
            }
            Err(crate::Error::ReadersChanged) => {
                settle(VOID, None)?;
                Err(crate::Error::ReadersChanged)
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
        releaser: Option<&mut dyn Releaser>,
        now: u64,
    ) -> Result<Published> {
        self.0.approval_publish(p, releaser, now)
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
    use spaces_core::wire::owner::KeeperReceipt;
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
    /// conversation of Mina's with Bob and her bot, epoch 1.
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
            readers: vec![g.owner, bob],
            bots: vec![bot],
            devices: Vec::new(),
            record: vec![1],
            abilities: None,
        };
        mina.private_start(
            conv,
            g.general,
            Some([1; 16]),
            &[bob],
            &msg(conv, 2),
            &sealed,
            Some(&mut crate::private::Released),
        )
        .unwrap();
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
        fn readers(&self) -> Vec<Id> {
            let mut r = vec![self.owner, self.bob];
            r.sort_unstable();
            r
        }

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
                readers: self.readers(),
                signed,
                files: NO_FILES,
                consent: [5; 32],
                issued: 1_000,
                expires: 1_000 + DAY_MS,
                repeat: None,
            }
        }

        /// Mina's device records the confirmed allowance of `p` in her own
        /// journal: consent, with a receipt naming her alone.
        fn allow(&self, p: &Publication) {
            struct Journal;
            impl crate::owner::Confirm for Journal {
                fn confirm(
                    &mut self,
                    c: &crate::owner::Commit,
                ) -> std::result::Result<Vec<u8>, ConfirmError> {
                    Ok(receipt(c.group, c.entry, c.content, vec![c.owner]))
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
            s.owner_append(&append, Some(&mut Journal)).unwrap();
        }
    }

    fn receipt(group: Id, message: Id, content: Hash, readers: Vec<Id>) -> Vec<u8> {
        KeeperReceipt {
            group,
            message,
            content,
            readers,
            head: [0; 32],
            generation: 1,
            position: 0,
            signature: vec![0; 64],
        }
        .encode()
    }

    /// A keeper double: up or down, and honest, or naming the owner alone.
    struct Keeper {
        calls: usize,
        up: bool,
        owner_only: Option<Id>,
    }

    fn keeper() -> Keeper {
        Keeper {
            calls: 0,
            up: true,
            owner_only: None,
        }
    }

    impl Releaser for Keeper {
        fn release(&mut self, r: &Release) -> std::result::Result<Vec<u8>, ConfirmError> {
            self.calls += 1;
            if !self.up {
                return Err(ConfirmError::Unavailable);
            }
            let readers = self
                .owner_only
                .map_or_else(|| r.readers.clone(), |o| vec![o]);
            Ok(receipt(r.group, r.message, r.content, readers))
        }
    }

    fn denied<T: std::fmt::Debug>(r: Result<T>) {
        assert!(matches!(r, Err(Error::Policy(Denied))), "{r:?}");
    }

    fn readers_changed<T: std::fmt::Debug>(r: Result<T>) {
        assert!(matches!(r, Err(Error::ReadersChanged)), "{r:?}");
    }

    #[test]
    fn the_receipt_names_every_reader_and_a_retry_never_publishes_twice() {
        let f = fixture();
        let bot = f.store.session(f.group, &key(9)).unwrap();
        let p = f.publication(20);
        f.allow(&p);
        let mut k = keeper();
        let Published::Sent(first) = bot.approval_publish(&p, Some(&mut k), 2_000).unwrap() else {
            panic!("not sent");
        };
        assert_eq!(
            KeeperReceipt::decode(&first.receipt).unwrap().readers,
            f.readers()
        );
        // The answer was lost: the same bytes again, and a lookup.
        let again = bot.approval_publish(&p, Some(&mut k), 3_000).unwrap();
        assert_eq!(again, Published::Sent(first.clone()));
        assert_eq!(k.calls, 1);
        let mina = f.store.session(f.group, &key(1)).unwrap();
        assert_eq!(mina.approval_lookup(p.id, f.owner).unwrap(), Some(first));
        let replies = mina
            .private_open(f.conv, 0, Some(&mut crate::private::Cleared))
            .unwrap()
            .entries;
        assert_eq!(replies.iter().filter(|e| e.signed == p.signed).count(), 1);
        // Other bytes under the same ID conflict.
        let mut other = f.publication(20);
        other.expires -= 1;
        assert!(matches!(
            bot.approval_publish(&other, Some(&mut k), 3_000),
            Err(Error::Policy(Conflict))
        ));
    }

    #[test]
    fn an_owner_only_receipt_never_releases_a_wider_delivery() {
        let f = fixture();
        let bot = f.store.session(f.group, &key(9)).unwrap();
        let p = f.publication(24);
        f.allow(&p);
        let mut narrow = Keeper {
            owner_only: Some(f.owner),
            ..keeper()
        };
        readers_changed(bot.approval_publish(&p, Some(&mut narrow), 2_000));
        let mina = f.store.session(f.group, &key(1)).unwrap();
        assert_eq!(mina.approval_lookup(p.id, f.owner).unwrap(), None);
        let replies = mina
            .private_open(f.conv, 0, Some(&mut crate::private::Cleared))
            .unwrap()
            .entries;
        assert!(replies.iter().all(|e| e.signed != p.signed));
        // An honest keeper afterwards releases it to everyone, once.
        let mut honest = keeper();
        assert!(matches!(
            bot.approval_publish(&p, Some(&mut honest), 2_000).unwrap(),
            Published::Sent(_)
        ));
    }

    #[test]
    fn readers_other_than_now_send_nothing() {
        let f = fixture();
        let bot = f.store.session(f.group, &key(9)).unwrap();
        let mina = f.store.session(f.group, &key(1)).unwrap();
        // The owner allowed it for herself alone; Bob reads it too.
        let mut narrower = f.publication(22);
        narrower.readers = vec![f.owner];
        f.allow(&narrower);
        let mut k = keeper();
        readers_changed(bot.approval_publish(&narrower, Some(&mut k), 2_000));
        // Bob left the conversation after the owner allowed it: a new epoch.
        let p = f.publication(25);
        f.allow(&p);
        mina.private_remove(f.conv, f.bob).unwrap();
        readers_changed(bot.approval_publish(&p, Some(&mut k), 2_000));
        assert_eq!(k.calls, 0);
        assert_eq!(mina.approval_lookup(p.id, f.owner).unwrap(), None);
    }

    #[test]
    fn nothing_goes_out_unconfirmed_unallowed_or_expired() {
        let f = fixture();
        let bot = f.store.session(f.group, &key(9)).unwrap();
        let mina = f.store.session(f.group, &key(1)).unwrap();
        let p = f.publication(21);
        // No allowance in the owner's stream.
        denied(bot.approval_publish(&p, Some(&mut keeper()), 2_000));
        f.allow(&p);
        // The keeper does not answer, or none is configured.
        let mut down = Keeper {
            up: false,
            ..keeper()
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
        let mut up = keeper();
        assert_eq!(
            bot.approval_publish(&p, Some(&mut up), p.expires).unwrap(),
            Published::Expired
        );
        assert_eq!(up.calls, 0);
        assert_eq!(mina.approval_lookup(p.id, f.owner).unwrap(), None);
    }

    #[test]
    fn nobody_else_publishes_or_looks_up() {
        let f = fixture();
        let p = f.publication(23);
        f.allow(&p);
        let mut k = keeper();
        // The owner's own device is not the bot, and Bob is neither.
        let mina = f.store.session(f.group, &key(1)).unwrap();
        let bob = f.store.session(f.group, &key(2)).unwrap();
        denied(mina.approval_publish(&p, Some(&mut k), 2_000));
        denied(bob.approval_publish(&p, Some(&mut k), 2_000));
        denied(bob.approval_lookup(p.id, f.owner));
        // Asking under his own name tells Bob nothing of Mina's.
        let bot = f.store.session(f.group, &key(9)).unwrap();
        bot.approval_publish(&p, Some(&mut k), 2_000).unwrap();
        assert_eq!(bob.approval_lookup(p.id, f.bob).unwrap(), None);
        assert_eq!(k.calls, 1);
    }
}
