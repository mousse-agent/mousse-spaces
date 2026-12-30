//! Private conversations under a channel message (permissions plan, stage 4):
//! routing, readers, reader-scoped history, counts and repliers.
//!
//! This layer decides who may read and post, and keeps each reader's view
//! exact. Content is sealed on the devices: a reply's text is ciphertext and
//! each epoch's key record is opaque bytes here. The store keeps only whom a
//! record was sealed for, so it can refuse a send or a record that does not
//! match the current readers. Nothing exposes it yet.
//!
//! The epoch advances on every change of readers or bots. A send names its
//! epoch; one under an old epoch, or before the current epoch has a key
//! record, is refused with [`crate::Error::ReadersChanged`] and not stored.
//!
//! Every reply, the first one included, is admitted only on a keeper send
//! receipt (S1): the keeper commits the exact signed bytes to every reader and
//! bot of the epoch at its confirmed head, through [`Releaser`], and the
//! receipt is stored with the reply in the same transaction. Without one
//! nothing is stored ([`crate::Error::Unconfirmed`]); a receipt for fewer or
//! other readers, such as an owner's own journal receipt, admits nothing.
//!
//! Readers are the people the starter chose, the starter, the Group owner and
//! the owner of each bot in the conversation (permissions plan, section 3).
//! Someone added later reads from the moment they were added.
use crate::approvals::{Release, Releaser};
use crate::owner::ConfirmError;
use crate::{Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::{
    wire::{approvals::files_digest, Hash, Message},
    Error::*,
};

/// Who wrote a reply: a person, or a bot (with the owner it posts under).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replier {
    Member(Id),
    Bot { bot: Id, member: Id },
}

/// Where devices are asked for: the channel of a conversation about to
/// start, or an existing conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivatePlace {
    Channel(Id),
    Conversation(Id),
}

/// An enrolled device a key record can be sealed to: its member, its
/// signing key, the seal key it enrolled and the proof binding the two
/// (checked by the server layer, opaque here), and what it declared it reads
/// (`crate::private_abilities`), if it declared anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealDevice {
    pub member: Id,
    pub device: spaces_core::PublicKey,
    pub seal_key: Vec<u8>,
    pub proof: Vec<u8>,
    pub abilities: Option<crate::DeviceAbilities>,
}

/// Upper bound on an enrolled seal key or proof.
const MAX_SEAL_BYTES: usize = 4096;

fn seal_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_seal_keys (
            device BLOB PRIMARY KEY CHECK(length(device)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            seal_key BLOB NOT NULL,
            proof BLOB NOT NULL
         ) STRICT;",
    )?;
    Ok(())
}

/// Where one private conversation stands for one of its current readers:
/// what a live watch compares to tell that reader, and no one else, that it
/// changed. It carries no words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateMark {
    pub conversation: Id,
    pub channel: Id,
    /// Moves with every change of readers, bots or keys.
    pub epoch: u64,
    /// The highest reply sequence kept.
    pub head: u64,
    /// The reader's own read position.
    pub read: u64,
}

/// One private conversation as one reader sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateRow {
    pub id: Id,
    pub channel: Id,
    /// The channel message it is under; `None` when started from the
    /// message box rather than from a message.
    pub under: Option<Id>,
    /// The member who started it.
    pub starter: Id,
    /// Replies this reader can read: exactly those from `reads_from` on
    /// and above `floor`.
    pub count: u64,
    /// Distinct authors of those replies, in the order of their first one.
    pub repliers: Vec<Replier>,
    /// The first sequence this reader may read (1 unless added later).
    pub reads_from: u64,
    /// The conversation's highest sequence, purged replies included.
    pub head: u64,
    /// The retention floor: replies at or below it are purged or hidden by
    /// retention, never counted and never returned.
    pub floor: u64,
    /// The last reply this reader can read, if any.
    pub last: Option<Id>,
    /// How many visible replies are unread now: those above
    /// `excluded_through` and the reader's read position.
    pub unread: u64,
    /// The last sequence this reader can never read: the higher of `floor`
    /// and `reads_from - 1`.
    pub excluded_through: u64,
    /// Changes exactly when the readers or bots do.
    pub audience_version: u64,
    /// The key epoch a send names now. It changes with the audience version
    /// and also when a reader enrolls or revokes a device.
    pub epoch: u64,
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
}

/// A reply as stored: its sequence, the epoch it was sealed under and its
/// signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateEntry {
    pub seq: u64,
    pub epoch: u64,
    pub signed: Vec<u8>,
}

/// A key record offered for the current epoch. The store does not read
/// `record`; it keeps whom it was sealed for and checks they are exactly the
/// conversation's readers and bots now, and that it was sealed to exactly
/// their enrolled, unrevoked devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochKey {
    pub readers: Vec<Id>,
    pub bots: Vec<Id>,
    /// The seal keys the record was sealed to, as the server layer read them
    /// from the signed record.
    pub devices: Vec<Vec<u8>>,
    pub record: Vec<u8>,
    /// The epoch's abilities record, for content past the old sealed caps:
    /// every device sealed to must have all its abilities.
    pub abilities: Option<crate::EpochMark>,
}

/// The key record of one epoch, as a reader fetches it, with its abilities
/// record if it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateKey {
    pub epoch: u64,
    pub record: Vec<u8>,
    pub abilities: Option<Vec<u8>>,
}

/// What a reader opens: the epoch to send under, the replies it may read
/// and the key records it may use for them and for the current epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateOpen {
    pub epoch: u64,
    pub entries: Vec<PrivateEntry>,
    pub keys: Vec<PrivateKey>,
    /// The conversation's highest sequence, purged replies included.
    pub head: u64,
    /// The retention floor: nothing at or below it is returned.
    pub floor: u64,
}

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_conversations (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            channel BLOB NOT NULL CHECK(length(channel)=16),
            under BLOB CHECK(under IS NULL OR length(under)=16),
            starter BLOB NOT NULL CHECK(length(starter)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_readers (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            reads_from INTEGER NOT NULL CHECK(reads_from>0),
            PRIMARY KEY(conversation,member)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_bots (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            bot BLOB NOT NULL CHECK(length(bot)=16),
            PRIMARY KEY(conversation,bot)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_messages (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            seq INTEGER NOT NULL CHECK(seq>0),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            id BLOB NOT NULL UNIQUE CHECK(length(id)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            bot BLOB CHECK(bot IS NULL OR length(bot)=16),
            signed BLOB NOT NULL,
            digest BLOB NOT NULL CHECK(length(digest)=32),
            committed INTEGER NOT NULL,
            PRIMARY KEY(conversation,seq)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_reads (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            member BLOB NOT NULL CHECK(length(member)=16),
            seq INTEGER NOT NULL CHECK(seq>=0),
            PRIMARY KEY(conversation,member)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_floor (
            conversation BLOB PRIMARY KEY CHECK(length(conversation)=16),
            seq INTEGER NOT NULL CHECK(seq>0)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_purged (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            seq INTEGER NOT NULL CHECK(seq>0),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            digest BLOB NOT NULL CHECK(length(digest)=32)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_receipts (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            receipt BLOB NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS private_keys (
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            epoch INTEGER NOT NULL CHECK(epoch>0),
            readers BLOB NOT NULL CHECK(length(readers)%16=0),
            bots BLOB NOT NULL CHECK(length(bots)%16=0),
            record BLOB NOT NULL,
            PRIMARY KEY(conversation,epoch)
         ) STRICT;",
    )?;
    Ok(())
}

pub(crate) fn exists(db: &Connection) -> Result<bool> {
    crate::bots::has_table(db, "private_conversations")
}

fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| crate::Error::Invalid)
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}

/// The member a principal reads as: a person, or a bot's owner.
fn reader(db: &Connection, actor: &Principal) -> Result<(Id, Option<Id>)> {
    match actor {
        Principal::Person { id, .. } => Ok((*id, None)),
        Principal::Bot(bot) => {
            let owner: Id =
                db.query_row("SELECT owner FROM active_bots WHERE id=?", [bot], |r| {
                    r.get(0)
                })?;
            Ok((owner, Some(*bot)))
        }
    }
}

fn group_owner(db: &Connection) -> Result<Id> {
    Ok(db.query_row(
        "SELECT id FROM members WHERE role='owner' AND active",
        [],
        |r| r.get(0),
    )?)
}

/// Whether `member`'s removal from the Group is pending: proposed but not
/// yet confirmed by the keeper. Until it settles they read and send nothing
/// private, nor do their bots.
pub(crate) fn pending(db: &Connection, member: Id) -> Result<bool> {
    if !crate::bots::has_table(db, "private_pending")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM private_pending WHERE member=?)",
        [member],
        |r| r.get(0),
    )?)
}

/// Whether `actor` reads conversation `id`, and from which sequence. A bot
/// reads only conversations it is in; a person only those they are a reader
/// of. No one whose removal is pending reads anything, nor do their bots.
pub(crate) fn reads_from(db: &Connection, actor: &Principal, id: Id) -> Result<Option<u64>> {
    if !exists(db)? {
        return Ok(None);
    }
    match actor {
        Principal::Person { id: me, .. } => {
            if pending(db, *me)? {
                return Ok(None);
            }
            db.query_row(
                "SELECT reads_from FROM private_readers WHERE conversation=? AND member=?",
                params![id, me],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(counter)
            .transpose()
        }
        Principal::Bot(bot) => {
            let owner: Option<Id> = db
                .query_row(
                    "SELECT b.owner FROM private_bots p JOIN bots b ON b.id=p.bot
                     WHERE p.conversation=? AND p.bot=?",
                    params![id, bot],
                    |r| r.get(0),
                )
                .optional()?;
            match owner {
                Some(owner) if !pending(db, owner)? => Ok(Some(1)),
                _ => Ok(None),
            }
        }
    }
}

/// Whose read position and own replies: a person's member ID, or a bot's
/// own ID (not its owner's).
fn whom(actor: &Principal) -> Id {
    match actor {
        Principal::Person { id, .. } => *id,
        Principal::Bot(bot) => *bot,
    }
}

fn read_position(db: &Connection, id: Id, who: Id) -> Result<u64> {
    counter(
        db.query_row(
            "SELECT seq FROM private_reads WHERE conversation=? AND member=?",
            params![id, who],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0),
    )
}

fn stored_floor(db: &Connection, id: Id) -> Result<u64> {
    if !crate::bots::has_table(db, "private_floor")? {
        return Ok(0);
    }
    counter(
        db.query_row(
            "SELECT seq FROM private_floor WHERE conversation=?",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0),
    )
}

/// The highest sequence, purged replies included, so none is reused.
fn head(db: &Connection, id: Id) -> Result<u64> {
    let stored = counter(db.query_row(
        "SELECT coalesce(max(seq),0) FROM private_messages WHERE conversation=?",
        [id],
        |r| r.get(0),
    )?)?;
    Ok(stored.max(stored_floor(db, id)?))
}

/// The highest sequence N such that every stored reply up to N is past the
/// cutoff, as for channels in [`crate::retention`].
fn prefix(db: &Connection, id: Id, cut: i64) -> Result<u64> {
    if cut == 0 {
        return Ok(0);
    }
    counter(db.query_row(
        "SELECT coalesce(
            (SELECT min(seq)-1 FROM private_messages WHERE conversation=?1 AND committed>=?2),
            (SELECT max(seq) FROM private_messages WHERE conversation=?1),
            0)",
        params![id, cut],
        |r| r.get(0),
    )?)
}

/// Replies at or below this are purged or hidden by retention: always a
/// contiguous prefix, never counted, never returned.
fn retention_floor(db: &Connection, id: Id, now: u64) -> Result<u64> {
    let hidden = prefix(db, id, crate::retention::cutoff(db, now)?)?;
    Ok(hidden.max(stored_floor(db, id)?))
}

/// Delete a conversation's expired prefix. Keep a tombstone of each reply,
/// so a retry still answers with its sequence, and drop the key records
/// that neither a remaining reply nor the current epoch needs.
fn purge_conversation(db: &Connection, id: Id, cut: i64) -> Result<()> {
    let upto = integer(prefix(db, id, cut)?)?;
    if upto == 0 {
        return Ok(());
    }
    db.execute(
        "INSERT INTO private_floor VALUES(?1,?2)
         ON CONFLICT(conversation) DO UPDATE SET seq=max(seq,excluded.seq)",
        params![id, upto],
    )?;
    db.execute(
        "INSERT OR IGNORE INTO private_purged
         SELECT id,conversation,seq,epoch,digest FROM private_messages
         WHERE conversation=? AND seq<=?",
        params![id, upto],
    )?;
    if crate::bots::has_table(db, "private_receipts")? {
        db.execute(
            "DELETE FROM private_receipts WHERE id IN
             (SELECT id FROM private_messages WHERE conversation=? AND seq<=?)",
            params![id, upto],
        )?;
    }
    db.execute(
        "DELETE FROM private_messages WHERE conversation=? AND seq<=?",
        params![id, upto],
    )?;
    db.execute(
        "DELETE FROM private_keys WHERE conversation=?1
         AND epoch<(SELECT epoch FROM private_conversations WHERE id=?1)
         AND epoch NOT IN (SELECT epoch FROM private_messages WHERE conversation=?1)",
        [id],
    )?;
    crate::private_abilities::forget_epochs(db, id)
}

/// Purge every private conversation's expired replies. Reads hide them
/// already; this frees the space. For the retention path (policy change).
// Unused while removals apply at once: apply.rs forgets the member (forget_member)
// and the server marks the gate pending (dispatch.rs). For a proposed removal.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn purge(db: &Connection, now: u64) -> Result<()> {
    let cut = crate::retention::cutoff(db, now)?;
    if cut == 0 || !exists(db)? {
        return Ok(());
    }
    let ids = {
        let mut q = db.prepare("SELECT id FROM private_conversations")?;
        let rows = q.query_map([], |r| r.get::<_, Id>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for id in ids {
        purge_conversation(db, id, cut)?;
    }
    Ok(())
}

/// Mark `member`'s removal from the Group pending: from now on, in this
/// transaction and after, they and their bots read and send nothing private.
/// Call when the removal is proposed, before the keeper confirms it.
// Unused while removals apply at once: apply.rs forgets the member (forget_member)
// and the server marks the gate pending (dispatch.rs). For a proposed removal.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn mark_pending(db: &Connection, member: Id) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_pending (
            member BLOB PRIMARY KEY CHECK(length(member)=16)
         ) STRICT;",
    )?;
    db.execute("INSERT OR IGNORE INTO private_pending VALUES(?)", [member])?;
    Ok(())
}

/// The keeper refused `member`'s removal: they read as before. A confirmed
/// removal is cleared by [`forget_member`].
pub(crate) fn clear_pending(db: &Connection, member: Id) -> Result<()> {
    if crate::bots::has_table(db, "private_pending")? {
        db.execute("DELETE FROM private_pending WHERE member=?", [member])?;
    }
    Ok(())
}

pub(crate) fn current_epoch(db: &Connection, id: Id) -> Result<u64> {
    counter(db.query_row(
        "SELECT epoch FROM private_conversations WHERE id=?",
        [id],
        |r| r.get(0),
    )?)
}

/// Readers or bots changed: what was sealed before no longer covers them.
fn advance(db: &Connection, id: Id) -> Result<()> {
    db.execute(
        "UPDATE private_conversations SET epoch=epoch+1 WHERE id=?",
        [id],
    )?;
    Ok(())
}

fn sorted(ids: &[Id]) -> Vec<Id> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// The key records the caller may use in conversation `id`, oldest epoch
/// first: the current epoch's and those of the epochs of the replies it
/// reads from seq `from` on, each only if it was sealed for the caller.
/// `private_open` and `private_keys_after` both give exactly these, so
/// neither grants more than the other. A device sealed to a capable epoch it
/// no longer reads gets `update_required`, never a record it can't use.
fn usable_keys(db: &Connection, actor: &Principal, id: Id, from: u64) -> Result<Vec<PrivateKey>> {
    let epoch = current_epoch(db, id)?;
    let mut q = db.prepare(
        "SELECT epoch,readers,bots,record FROM private_keys WHERE conversation=?1
         AND (epoch=?2 OR epoch IN
              (SELECT epoch FROM private_messages WHERE conversation=?1 AND seq>=?3))
         ORDER BY epoch",
    )?;
    let rows = q.query_map(params![id, integer(epoch)?, integer(from)?], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, Vec<u8>>(3)?,
        ))
    })?;
    let mut keys: Vec<PrivateKey> = Vec::new();
    for row in rows {
        let (at, readers, bots, record) = row?;
        let mine = match actor {
            Principal::Person { id: me, .. } => ids(&readers)?.contains(me),
            Principal::Bot(bot) => ids(&bots)?.contains(bot),
        };
        if mine {
            let mark = crate::private_abilities::mark_of(db, id, at)?;
            keys.push(PrivateKey {
                epoch: counter(at)?,
                record,
                abilities: mark.map(|m| m.signed),
            });
        }
    }
    if let Principal::Person { device, .. } = actor {
        for k in keys.iter().filter(|k| k.abilities.is_some()) {
            if crate::private_abilities::downgraded(db, id, integer(k.epoch)?, *device)? {
                return Err(crate::Error::UpdateRequired);
            }
        }
    }
    Ok(keys)
}

fn ids(blob: &[u8]) -> Result<Vec<Id>> {
    if !blob.len().is_multiple_of(16) {
        return Err(crate::Error::Invalid);
    }
    blob.chunks_exact(16)
        .map(|c| Id::try_from(c).map_err(|_| crate::Error::Invalid))
        .collect()
}

/// The current readers and bots, each sorted.
pub(crate) fn members(db: &Connection, id: Id) -> Result<(Vec<Id>, Vec<Id>)> {
    let list = |sql: &str| -> Result<Vec<Id>> {
        let mut q = db.prepare(sql)?;
        let rows = q.query_map([id], |r| r.get::<_, Id>(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    };
    Ok((
        list("SELECT member FROM private_readers WHERE conversation=? ORDER BY member")?,
        list("SELECT bot FROM private_bots WHERE conversation=? ORDER BY bot")?,
    ))
}

/// The enrolled seal keys of the unrevoked devices of `readers`, sorted and
/// without repeats. A bot reads on its owner's devices, and its owner is a
/// reader, so this is every device a key record must be sealed to.
pub(crate) fn recipients(db: &Connection, readers: &[Id]) -> Result<Vec<Vec<u8>>> {
    if !crate::bots::has_table(db, "private_seal_keys")? {
        return Ok(Vec::new());
    }
    let mut q = db.prepare(&format!(
        "SELECT s.seal_key FROM devices d
         JOIN private_seal_keys s ON s.device=d.id AND s.member=d.member_id
         WHERE d.member_id=? AND NOT d.revoked{}",
        crate::account::unsuspended(db, crate::clock::now())?
    ))?;
    let mut out = Vec::new();
    for reader in readers {
        let rows = q.query_map([reader], |r| r.get::<_, Vec<u8>>(0))?;
        for key in rows {
            out.push(key?);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Keep `key` as the record of `epoch`, once. It must be sealed for exactly
/// the current readers and bots, and to exactly their enrolled, unrevoked
/// devices: a missing, extra or revoked one is refused with
/// [`crate::Error::ReadersChanged`], so the sender seals again. The same
/// record again is the same store.
fn store_key(db: &Connection, id: Id, epoch: u64, key: &EpochKey) -> Result<()> {
    let (readers, bots) = members(db, id)?;
    if key.record.is_empty() || sorted(&key.readers) != readers || sorted(&key.bots) != bots {
        return Err(Denied.into());
    }
    let mut devices = key.devices.clone();
    devices.sort();
    if devices.windows(2).any(|w| w[0] == w[1]) || devices != recipients(db, &readers)? {
        return Err(crate::Error::ReadersChanged);
    }
    // A capable epoch only when every device sealed to reads what it needs.
    if let Some(mark) = &key.abilities {
        if !crate::private_abilities::covered(db, &devices, &mark.required)? {
            return Err(crate::Error::ReadersChanged);
        }
    }
    if let Some(record) = db
        .query_row(
            "SELECT record FROM private_keys WHERE conversation=? AND epoch=?",
            params![id, integer(epoch)?],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
    {
        let mark = crate::private_abilities::mark_of(db, id, integer(epoch)?)?;
        return if record == key.record && mark == key.abilities {
            Ok(())
        } else {
            Err(Conflict.into())
        };
    }
    if let Some(mark) = &key.abilities {
        crate::private_abilities::store_mark(db, id, integer(epoch)?, mark, &devices)?;
    }
    db.execute(
        "INSERT INTO private_keys VALUES(?,?,?,?,?)",
        params![
            id,
            integer(epoch)?,
            readers.concat(),
            bots.concat(),
            key.record
        ],
    )?;
    Ok(())
}

/// Why the server's authority refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not a reader now: removed, removal pending, or a device revoked.
    Denied,
    /// Current authority could not be established (no fresh head proof).
    Unconfirmed,
}

/// The server's confirmed authority (its gate at a fresh keeper and witness
/// head), asked inside the transaction that serves restricted content, so a
/// revocation cannot fall between the check and the release (D5). What the
/// serving disk alone says is never enough.
pub trait Authority {
    /// The caller, reading as `member`, may be served restricted content now.
    fn reader(&mut self, member: Id) -> std::result::Result<(), Refused>;
}

fn cleared(authority: Option<&mut dyn Authority>, member: Id) -> Result<()> {
    match authority.map(|a| a.reader(member)) {
        Some(Ok(())) => Ok(()),
        Some(Err(Refused::Denied)) => Err(Denied.into()),
        Some(Err(Refused::Unconfirmed)) | None => Err(crate::Error::Unconfirmed),
    }
}

/// How a reply is admitted: released now by the keeper, or already released
/// by an approval publication (its receipt names the same message and every
/// reader of the epoch, checked here again).
pub(crate) enum Admit<'a> {
    Keeper(Option<&'a mut dyn Releaser>),
    Released(&'a [u8]),
}

/// What the keeper commits for a reply: the exact signed bytes under the
/// epoch, its readers and its bots.
fn send_content(signed: &[u8], epoch: u64, readers: &[Id], bots: &[Id]) -> Hash {
    let (readers, bots) = (readers.concat(), bots.concat());
    files_digest(&[
        ("mousse private send v1", signed),
        ("epoch", &epoch.to_be_bytes()),
        ("readers", &readers),
        ("bots", &bots),
    ])
}

/// The readers and bots the epoch's key record was sealed for.
fn sealed_to(db: &Connection, id: Id, epoch: u64) -> Result<Option<(Vec<Id>, Vec<Id>)>> {
    db.query_row(
        "SELECT readers,bots FROM private_keys WHERE conversation=? AND epoch=?",
        params![id, integer(epoch)?],
        |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
    )
    .optional()?
    .map(|(r, b)| Ok((ids(&r)?, ids(&b)?)))
    .transpose()
}

fn receipts_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_receipts (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            receipt BLOB NOT NULL
         ) STRICT;",
    )?;
    Ok(())
}

/// Store a reply after checking it is the caller's own, for this
/// conversation, sealed under the current epoch's key, and released by the
/// keeper to every reader and bot of that epoch. The receipt goes in with it.
#[allow(clippy::too_many_arguments)]
fn append(
    session: &Session<'_>,
    db: &Connection,
    actor: &Principal,
    id: Id,
    epoch: u64,
    signed: &[u8],
    now: u64,
    admit: Admit<'_>,
) -> Result<u64> {
    let (m, digest) = Message::verify(signed).map_err(|_| Denied)?;
    let (member, bot) = reader(db, actor)?;
    if m.group != session.group || m.channel != id || m.author != session.key || m.member != member
    {
        return Err(Denied.into());
    }
    if reads_from(db, actor, id)?.is_none() {
        return Err(Denied.into());
    }
    // The same message again is the same reply.
    if let Some((seq, stored, at)) = db
        .query_row(
            "SELECT seq,signed,epoch FROM private_messages WHERE id=?",
            [m.id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?
    {
        // Only ever stored with its receipt; the exact retry answers alike.
        return if stored == signed && counter(at)? == epoch {
            counter(seq)
        } else {
            Err(Conflict.into())
        };
    }
    // So is one retention already purged, by its digest.
    if let Some((conversation, seq, at, stored)) = db
        .query_row(
            "SELECT conversation,seq,epoch,digest FROM private_purged WHERE id=?",
            [m.id],
            |r| {
                Ok((
                    r.get::<_, Id>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, [u8; 32]>(3)?,
                ))
            },
        )
        .optional()?
    {
        return if conversation == id && stored == digest && counter(at)? == epoch {
            counter(seq)
        } else {
            Err(Conflict.into())
        };
    }
    let current = current_epoch(db, id)?;
    let Some((readers, bots)) = sealed_to(db, id, current)? else {
        return Err(crate::Error::ReadersChanged);
    };
    if epoch != current || members(db, id)? != (readers.clone(), bots.clone()) {
        return Err(crate::Error::ReadersChanged);
    }
    // A capable epoch, once a device sealed to no longer reads what it
    // needs: seal again.
    if let Some(mark) = crate::private_abilities::mark_of(db, id, integer(current)?)? {
        let devices = recipients(db, &readers)?;
        if !crate::private_abilities::covered(db, &devices, &mark.required)? {
            return Err(crate::Error::ReadersChanged);
        }
    }
    // A bot's private answer needs an asker whose right is confirmed at the
    // gate's head (D5); a private send names none, so only an approval
    // publication, released with the owner's confirmed consent, gets in.
    if matches!(actor, Principal::Bot(_)) && matches!(admit, Admit::Keeper(_)) {
        return Err(crate::Error::Unconfirmed);
    }
    // Released to every reader of this epoch, or nothing is stored.
    let receipt = match admit {
        Admit::Released(receipt) => receipt.to_vec(),
        Admit::Keeper(None) => return Err(crate::Error::Unconfirmed),
        Admit::Keeper(Some(keeper)) => {
            let release = Release {
                group: session.group,
                message: m.id,
                content: send_content(signed, epoch, &readers, &bots),
                epoch,
                readers: readers.clone(),
                bots: bots.clone(),
                revision: crate::view::revision(db)?,
            };
            let receipt = match keeper.release(&release) {
                Ok(r) => r,
                Err(ConfirmError::Unavailable) => return Err(crate::Error::Unconfirmed),
                Err(ConfirmError::Conflict) => return Err(Conflict.into()),
            };
            let ours = crate::genesis::vouches(
                db,
                session.group,
                &receipt,
                m.id,
                Some(&release.content),
                &readers,
                &bots,
                epoch,
            )?;
            if !ours {
                return Err(crate::Error::ReadersChanged);
            }
            receipt
        }
    };
    let vouched = crate::genesis::vouches(
        db,
        session.group,
        &receipt,
        m.id,
        None,
        &readers,
        &bots,
        epoch,
    )?;
    if !vouched {
        // Fewer or other readers (an owner's journal receipt among them).
        return Err(crate::Error::ReadersChanged);
    }
    purge_conversation(db, id, crate::retention::cutoff(db, now)?)?;
    let seq = head(db, id)?.checked_add(1).ok_or(Limit)?;
    db.execute(
        "INSERT INTO private_messages(conversation,seq,epoch,id,member,bot,signed,digest,committed)
         VALUES(?,?,?,?,?,?,?,?,?)",
        params![
            id,
            integer(seq)?,
            integer(epoch)?,
            m.id,
            member,
            bot,
            signed,
            digest,
            integer(now)?
        ],
    )?;
    receipts_table(db)?;
    db.execute(
        "INSERT INTO private_receipts VALUES(?,?)",
        params![m.id, receipt],
    )?;
    Ok(seq)
}

impl Session<'_> {
    /// Start a private conversation in `channel`, under the message `under`
    /// or, with `None`, from the message box. Started with the
    /// people chosen and the bots `key` was sealed for, its epoch 1 key record
    /// and its first reply. Everyone chosen must be able to read the channel.
    /// The Group owner and the owners of the bots read it too, so `key` must
    /// name them among its readers. The first reply is admitted only on the
    /// keeper's release to all of them, or the whole start is undone.
    #[allow(clippy::too_many_arguments)]
    pub fn private_start(
        &self,
        id: Id,
        channel: Id,
        under: Option<Id>,
        with: &[Id],
        first: &[u8],
        key: &EpochKey,
        releaser: Option<&mut dyn Releaser>,
    ) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id: me, .. } = &actor else {
                return Err(Denied.into());
            };
            let me = *me;
            let bots = sorted(&key.bots);
            let place = actor.channel(db, channel)?;
            if let Some(under) = under {
                let parent: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM messages WHERE id=? AND channel=?)",
                    params![under, channel],
                    |r| r.get(0),
                )?;
                if !parent {
                    return Err(Denied.into());
                }
            }
            let (members, channel_bots) = crate::view::selection(db, &actor, &place)?;
            if with.iter().any(|m| members.binary_search(m).is_err())
                || bots.iter().any(|b| channel_bots.binary_search(b).is_err())
            {
                return Err(Denied.into());
            }
            tables(db)?;
            if let Some(existing) = db
                .query_row(
                    "SELECT channel,under,starter FROM private_conversations WHERE id=?",
                    [id],
                    |r| {
                        Ok((
                            r.get::<_, Id>(0)?,
                            r.get::<_, Option<Id>>(1)?,
                            r.get::<_, Id>(2)?,
                        ))
                    },
                )
                .optional()?
            {
                // A retry of the same start answers with its first reply.
                let record: Option<Vec<u8>> = db
                    .query_row(
                        "SELECT record FROM private_keys WHERE conversation=? AND epoch=1",
                        [id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if existing != (channel, under, me) || record.as_ref() != Some(&key.record) {
                    return Err(Conflict.into());
                }
                return append(
                    self,
                    db,
                    &actor,
                    id,
                    1,
                    first,
                    crate::retention::now(),
                    Admit::Keeper(releaser),
                );
            }
            db.execute(
                "INSERT INTO private_conversations VALUES(?,?,?,?,1)",
                params![id, channel, under, me],
            )?;
            let mut readers: Vec<Id> = with.to_vec();
            readers.push(me);
            readers.push(group_owner(db)?);
            for bot in &bots {
                db.execute("INSERT INTO private_bots VALUES(?,?)", params![id, bot])?;
                readers.push(db.query_row(
                    "SELECT owner FROM active_bots WHERE id=?",
                    [bot],
                    |r| r.get(0),
                )?);
            }
            for m in sorted(&readers) {
                db.execute("INSERT INTO private_readers VALUES(?,?,1)", params![id, m])?;
            }
            store_key(db, id, 1, key)?;
            append(
                self,
                db,
                &actor,
                id,
                1,
                first,
                crate::retention::now(),
                Admit::Keeper(releaser),
            )
        })
    }

    /// A reply in a conversation the caller reads, sealed under `epoch`.
    /// Refused with [`crate::Error::ReadersChanged`] unless `epoch` is the
    /// current one and has a key record, and with [`crate::Error::Unconfirmed`]
    /// unless `releaser` (the keeper) releases it to every reader and bot of
    /// that epoch; nothing is stored then. The exact bytes again answer with
    /// the same sequence.
    pub fn private_send(
        &self,
        id: Id,
        epoch: u64,
        signed: &[u8],
        releaser: Option<&mut dyn Releaser>,
    ) -> Result<u64> {
        self.private_send_at(id, epoch, signed, releaser, crate::retention::now())
    }

    /// [`Self::private_send`] committed at `now`.
    pub fn private_send_at(
        &self,
        id: Id,
        epoch: u64,
        signed: &[u8],
        releaser: Option<&mut dyn Releaser>,
        now: u64,
    ) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            append(
                self,
                db,
                &actor,
                id,
                epoch,
                signed,
                now,
                Admit::Keeper(releaser),
            )
        })
    }

    /// An approval publication the keeper already released to every reader
    /// (`approvals.rs` checked its receipt): stored with that receipt.
    pub(crate) fn private_send_released(
        &self,
        id: Id,
        epoch: u64,
        signed: &[u8],
        receipt: &[u8],
        now: u64,
    ) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            append(
                self,
                db,
                &actor,
                id,
                epoch,
                signed,
                now,
                Admit::Released(receipt),
            )
        })
    }

    /// The private conversations the caller reads now, each with where it
    /// stands. A removed reader, a bot, a member not yet admitted or anyone
    /// outside a conversation gets nothing for it.
    pub fn private_marks(&self) -> Result<Vec<PrivateMark>> {
        self.transaction(Deferred, |db, actor| {
            let Principal::Person { id: me, .. } = &actor else {
                return Ok(Vec::new());
            };
            if !exists(db)? || pending(db, *me)? {
                return Ok(Vec::new());
            }
            let mut q = db.prepare(
                "SELECT c.id,c.channel,c.epoch,
                    COALESCE((SELECT MAX(seq) FROM private_messages m WHERE m.conversation=c.id),0),
                    COALESCE((SELECT seq FROM private_reads d
                              WHERE d.conversation=c.id AND d.member=r.member),0)
                 FROM private_conversations c
                 JOIN private_readers r ON r.conversation=c.id
                 WHERE r.member=? ORDER BY c.id",
            )?;
            let rows = q.query_map([me], |r| {
                Ok((
                    r.get::<_, Id>(0)?,
                    r.get::<_, Id>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (conversation, channel, epoch, head, read) = row?;
                out.push(PrivateMark {
                    conversation,
                    channel,
                    epoch: counter(epoch)?,
                    head: counter(head)?,
                    read: counter(read)?,
                });
            }
            Ok(out)
        })
    }

    /// The Group and the member the caller reads as (a bot reads as its
    /// owner): whom the server's gate must clear before any read.
    pub fn private_reader(&self) -> Result<(Id, Id)> {
        self.transaction(Deferred, |db, actor| {
            Ok((self.group, reader(db, &actor)?.0))
        })
    }

    /// Add a person who can read the channel. They read from now on, and
    /// the conversation moves to a new epoch that needs a new key record.
    /// Returns the conversation's epoch afterwards.
    pub fn private_add(&self, id: Id, member: Id) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            if reads_from(db, &actor, id)?.is_none() || matches!(actor, Principal::Bot(_)) {
                return Err(Denied.into());
            }
            let channel: Id = db.query_row(
                "SELECT channel FROM private_conversations WHERE id=?",
                [id],
                |r| r.get(0),
            )?;
            let place = actor.channel(db, channel)?;
            let (members, _) = crate::view::selection(db, &actor, &place)?;
            if members.binary_search(&member).is_err() {
                return Err(Denied.into());
            }
            let from = head(db, id)? + 1;
            if db.execute(
                "INSERT OR IGNORE INTO private_readers VALUES(?,?,?)",
                params![id, member, integer(from)?],
            )? == 1
            {
                advance(db, id)?;
            }
            current_epoch(db, id)
        })
    }

    /// Remove a reader. Only the starter or the Group owner may, and neither
    /// the Group owner nor the owner of a bot in the conversation can be
    /// removed. The removed reader gets nothing further, also of older
    /// replies, and the conversation moves to a new epoch. Removing someone
    /// who is not a reader changes nothing.
    /// Returns the conversation's epoch afterwards.
    pub fn private_remove(&self, id: Id, member: Id) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id: me, .. } = &actor else {
                return Err(Denied.into());
            };
            if reads_from(db, &actor, id)?.is_none() {
                return Err(Denied.into());
            }
            let starter: Id = db.query_row(
                "SELECT starter FROM private_conversations WHERE id=?",
                [id],
                |r| r.get(0),
            )?;
            let owner = group_owner(db)?;
            let owns_bot: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM private_bots p JOIN bots b ON b.id=p.bot
                 WHERE p.conversation=? AND b.owner=?)",
                params![id, member],
                |r| r.get(0),
            )?;
            if (*me != starter && *me != owner) || member == owner || owns_bot {
                return Err(Denied.into());
            }
            if db.execute(
                "DELETE FROM private_readers WHERE conversation=? AND member=?",
                params![id, member],
            )? == 1
            {
                db.execute(
                    "DELETE FROM private_reads WHERE conversation=? AND member=?",
                    params![id, member],
                )?;
                advance(db, id)?;
            }
            current_epoch(db, id)
        })
    }

    /// Store the key record of the current epoch, once. Only someone who
    /// reads the conversation may, and only for exactly its current readers
    /// and bots. An old `epoch` is refused with
    /// [`crate::Error::ReadersChanged`]; a different record for an epoch
    /// that already has one conflicts.
    pub fn private_rekey(&self, id: Id, epoch: u64, key: &EpochKey) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            if reads_from(db, &actor, id)?.is_none() {
                return Err(Denied.into());
            }
            if epoch != current_epoch(db, id)? {
                return Err(crate::Error::ReadersChanged);
            }
            store_key(db, id, epoch, key)
        })
    }

    /// Replies from `after` on that the caller may read, oldest first, with
    /// the current epoch and the key records the caller may use: those of
    /// the epochs of the replies it reads and of the current epoch, each
    /// only if it was sealed for the caller.
    /// Where the reply with message ID `message` is, if the caller reads
    /// it: its conversation and seq. `None` both when no reply has that ID
    /// and when it is in a conversation the caller does not read, or before
    /// where they read or at or below the retention floor: a non-reader
    /// learns nothing, not even that it exists.
    pub fn private_find(&self, message: Id) -> Result<Option<(Id, u64)>> {
        self.private_find_at(message, crate::retention::now())
    }

    /// [`Self::private_find`] as of `now`.
    pub fn private_find_at(&self, message: Id, now: u64) -> Result<Option<(Id, u64)>> {
        self.transaction(Deferred, |db, actor| {
            if !exists(db)? {
                return Ok(None);
            }
            let row: Option<(Id, i64)> = db
                .query_row(
                    "SELECT conversation,seq FROM private_messages WHERE id=?",
                    [message],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((conversation, seq)) = row else {
                return Ok(None);
            };
            let seq = counter(seq)?;
            let Some(from) = reads_from(db, &actor, conversation)? else {
                return Ok(None);
            };
            let floor = retention_floor(db, conversation, now)?;
            if seq < from || seq <= floor {
                return Ok(None);
            }
            Ok(Some((conversation, seq)))
        })
    }

    /// Only once `authority` clears the caller, in the same transaction.
    pub fn private_open(
        &self,
        id: Id,
        after: u64,
        authority: Option<&mut dyn Authority>,
    ) -> Result<PrivateOpen> {
        self.private_open_at(id, after, authority, crate::retention::now())
    }

    /// [`Self::private_open`] as of `now`: nothing at or below the
    /// retention floor is returned.
    pub fn private_open_at(
        &self,
        id: Id,
        after: u64,
        authority: Option<&mut dyn Authority>,
        now: u64,
    ) -> Result<PrivateOpen> {
        self.transaction(Deferred, |db, actor| {
            cleared(authority, reader(db, &actor)?.0)?;
            let floor = retention_floor(db, id, now)?;
            let from = reads_from(db, &actor, id)?
                .ok_or(Denied)?
                .max(floor.saturating_add(1));
            let start = integer(from.max(after.saturating_add(1)))?;
            let mut q = db.prepare(
                "SELECT seq,epoch,signed FROM private_messages
                 WHERE conversation=? AND seq>=? ORDER BY seq",
            )?;
            let rows = q.query_map(params![id, start], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            let entries = rows
                .map(|r| {
                    let (seq, epoch, signed) = r?;
                    Ok(PrivateEntry {
                        seq: counter(seq)?,
                        epoch: counter(epoch)?,
                        signed,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let epoch = current_epoch(db, id)?;
            let keys = usable_keys(db, &actor, id, from)?;
            Ok(PrivateOpen {
                epoch,
                entries,
                keys,
                head: head(db, id)?,
                floor,
            })
        })
    }

    /// The key records of conversation `id` the caller may use, for at most
    /// `take` epochs past `after` (keyset, by epoch): exactly those
    /// [`Self::private_open`] gives it, never more. Also the last epoch given
    /// when more follow, to ask past next.
    /// Only once `authority` clears the caller, in the same transaction.
    pub fn private_keys_after(
        &self,
        id: Id,
        after: u64,
        take: usize,
        authority: Option<&mut dyn Authority>,
    ) -> Result<(Vec<PrivateKey>, Option<u64>)> {
        self.private_keys_after_at(id, after, take, authority, crate::retention::now())
    }

    /// [`Self::private_keys_after`] as of `now`, for the retention floor.
    pub fn private_keys_after_at(
        &self,
        id: Id,
        after: u64,
        take: usize,
        authority: Option<&mut dyn Authority>,
        now: u64,
    ) -> Result<(Vec<PrivateKey>, Option<u64>)> {
        self.transaction(Deferred, |db, actor| {
            cleared(authority, reader(db, &actor)?.0)?;
            // Where `private_open` reads from, the same way.
            let floor = retention_floor(db, id, now)?;
            let from = reads_from(db, &actor, id)?
                .ok_or(Denied)?
                .max(floor.saturating_add(1));
            let mut keys = usable_keys(db, &actor, id, from)?;
            keys.retain(|k| k.epoch > after);
            let more = keys.len() > take;
            keys.truncate(take);
            let next = keys.last().map(|k| k.epoch).filter(|_| more);
            Ok((keys, next))
        })
    }

    /// Move the caller's read position in conversation `id` forward to
    /// `seq`, never beyond its head and never back. Returns the position.
    pub fn private_mark_read(&self, id: Id, seq: u64) -> Result<u64> {
        self.transaction(Immediate, |db, actor| {
            reads_from(db, &actor, id)?.ok_or(Denied)?;
            let seq = integer(seq.min(head(db, id)?))?;
            db.execute(
                "INSERT INTO private_reads VALUES(?1,?2,?3)
                 ON CONFLICT(conversation,member) DO UPDATE SET seq=max(seq,excluded.seq)",
                params![id, whom(&actor), seq],
            )?;
            read_position(db, id, whom(&actor))
        })
    }

    /// Enroll the caller's own device's seal key with its proof, replacing
    /// any earlier one for this device. The server layer checks the proof;
    /// the store keeps both as opaque bytes. People only. A new or changed
    /// seal key moves every conversation the caller reads to a new epoch, so
    /// nothing more is sent until a record is sealed to it too.
    pub fn private_enroll(&self, seal_key: &[u8], proof: &[u8]) -> Result<()> {
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = &actor else {
                return Err(Denied.into());
            };
            if pending(db, *id)? {
                return Err(Denied.into());
            }
            if seal_key.is_empty() || proof.is_empty() {
                return Err(Denied.into());
            }
            if seal_key.len() > MAX_SEAL_BYTES || proof.len() > MAX_SEAL_BYTES {
                return Err(Limit.into());
            }
            seal_table(db)?;
            let before: Option<Vec<u8>> = db
                .query_row(
                    "SELECT seal_key FROM private_seal_keys WHERE device=?",
                    [device],
                    |r| r.get(0),
                )
                .optional()?;
            if before.as_deref() != Some(seal_key) {
                devices_changed(db, *id)?;
                // A declaration names the seal key it was made for.
                crate::private_abilities::forget_device(db, *device)?;
            }
            db.execute(
                "INSERT INTO private_seal_keys VALUES(?1,?2,?3,?4)
                 ON CONFLICT(device) DO UPDATE SET
                    member=excluded.member, seal_key=excluded.seal_key, proof=excluded.proof",
                params![device, id, seal_key, proof],
            )?;
            Ok(())
        })
    }

    /// The enrolled, active devices of `whose`, to seal a key record for
    /// them, sorted by member then device; devices that have not enrolled
    /// are left out. A bot resolves to its owner's devices. For a conversation about to
    /// start each must be able to read the channel (the caller too); for an
    /// existing one each must read it now (the caller too). Anyone else, or
    /// anyone whose removal is pending, refuses the whole request.
    pub fn private_devices(&self, place: PrivatePlace, whose: &[Id]) -> Result<Vec<SealDevice>> {
        self.transaction(Deferred, |db, actor| {
            let (people, bots): (Vec<Id>, Vec<Id>) = match place {
                PrivatePlace::Channel(channel) => {
                    let place = actor.channel(db, channel)?;
                    crate::view::selection(db, &actor, &place)?
                }
                PrivatePlace::Conversation(id) => {
                    reads_from(db, &actor, id)?.ok_or(Denied)?;
                    members(db, id)?
                }
            };
            let mut owners = Vec::new();
            for m in whose {
                if people.binary_search(m).is_ok() {
                    owners.push(*m);
                } else if bots.binary_search(m).is_ok() {
                    owners.push(db.query_row(
                        "SELECT owner FROM active_bots WHERE id=?",
                        [m],
                        |r| r.get::<_, Id>(0),
                    )?);
                } else {
                    return Err(Denied.into());
                }
            }
            let mut out = Vec::new();
            for owner in sorted(&owners) {
                if pending(db, owner)? {
                    return Err(Denied.into());
                }
            }
            if !crate::bots::has_table(db, "private_seal_keys")? {
                return Ok(out);
            }
            let mut q = db.prepare(&format!(
                "SELECT d.pub,s.seal_key,s.proof,d.id FROM devices d
                 JOIN private_seal_keys s ON s.device=d.id AND s.member=d.member_id
                 WHERE d.member_id=? AND NOT d.revoked{} ORDER BY d.id",
                crate::account::unsuspended(db, crate::clock::now())?
            ))?;
            for owner in sorted(&owners) {
                let rows = q
                    .query_map([owner], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, Id>(3)?,
                        ))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for (key, seal_key, proof, id) in rows {
                    out.push(SealDevice {
                        member: owner,
                        device: spaces_core::PublicKey::from_sec1(&key)
                            .map_err(|_| crate::Error::Invalid)?,
                        seal_key,
                        proof,
                        abilities: crate::private_abilities::of(db, id)?,
                    });
                }
            }
            Ok(out)
        })
    }

    /// The private conversations in `channel` the caller reads, each with
    /// its exact count and repliers as this caller sees them.
    /// Only once `authority` clears the caller, in the same transaction.
    pub fn private_list(
        &self,
        channel: Id,
        authority: Option<&mut dyn Authority>,
    ) -> Result<Vec<PrivateRow>> {
        self.private_list_at(channel, authority, crate::retention::now())
    }

    /// [`Self::private_list`] as of `now`: replies at or below the retention
    /// floor never count.
    pub fn private_list_at(
        &self,
        channel: Id,
        authority: Option<&mut dyn Authority>,
        now: u64,
    ) -> Result<Vec<PrivateRow>> {
        self.transaction(Deferred, |db, actor| {
            cleared(authority, reader(db, &actor)?.0)?;
            actor.channel(db, channel)?;
            if !exists(db)? {
                return Ok(Vec::new());
            }
            let ids: Vec<Id> = {
                let mut q =
                    db.prepare("SELECT id FROM private_conversations WHERE channel=? ORDER BY id")?;
                let rows = q.query_map([channel], |r| r.get::<_, Id>(0))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            let mut out = Vec::new();
            for id in ids {
                let Some(from) = reads_from(db, &actor, id)? else {
                    continue;
                };
                let floor = retention_floor(db, id, now)?;
                let visible = from.max(floor.saturating_add(1));
                let (under, starter): (Option<Id>, Id) = db.query_row(
                    "SELECT under,starter FROM private_conversations WHERE id=?",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let mut q = db.prepare(
                    "SELECT seq,id,member,bot FROM private_messages
                     WHERE conversation=? AND seq>=? ORDER BY seq",
                )?;
                let replies = q
                    .query_map(params![id, integer(visible)?], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Id>(1)?,
                            r.get::<_, Id>(2)?,
                            r.get::<_, Option<Id>>(3)?,
                        ))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let excluded_through = visible - 1;
                let read = read_position(db, id, whom(&actor))?.max(excluded_through);
                // The reader's own replies are never unread for them.
                let own = |member: &Id, bot: &Option<Id>| match &actor {
                    Principal::Person { id, .. } => bot.is_none() && member == id,
                    Principal::Bot(b) => bot.as_ref() == Some(b),
                };
                let mut unread = 0;
                for (seq, _, member, bot) in &replies {
                    if counter(*seq)? > read && !own(member, bot) {
                        unread += 1;
                    }
                }
                let mut repliers: Vec<Replier> = Vec::new();
                for (_, _, member, bot) in &replies {
                    let who = match bot {
                        Some(bot) => Replier::Bot {
                            bot: *bot,
                            member: *member,
                        },
                        None => Replier::Member(*member),
                    };
                    if !repliers.contains(&who) {
                        repliers.push(who);
                    }
                }
                let (readers, bots) = members(db, id)?;
                out.push(PrivateRow {
                    id,
                    channel,
                    under,
                    count: replies.len() as u64,
                    repliers,
                    reads_from: from,
                    head: head(db, id)?,
                    floor,
                    last: replies.last().map(|r| r.1),
                    unread,
                    excluded_through,
                    audience_version: audience_version(db, id)?,
                    epoch: current_epoch(db, id)?,
                    starter,
                    readers,
                    bots,
                });
            }
            Ok(out)
        })
    }
}

/// A member left the Group: they read no private conversation any more, nor
/// do their bots, and their removal is no longer pending. Each conversation
/// they or their bots were in moves to a new epoch.
pub(crate) fn forget_member(db: &Connection, member: Id) -> Result<()> {
    if exists(db)? {
        db.execute(
            "UPDATE private_conversations SET epoch=epoch+1 WHERE id IN (
                SELECT conversation FROM private_readers WHERE member=?1
                UNION SELECT p.conversation FROM private_bots p JOIN bots b ON b.id=p.bot
                      WHERE b.owner=?1)",
            [member],
        )?;
        db.execute(
            "DELETE FROM private_bots WHERE bot IN (SELECT id FROM bots WHERE owner=?)",
            [member],
        )?;
        db.execute(
            "DELETE FROM private_reads WHERE member=?1
             OR member IN (SELECT id FROM bots WHERE owner=?1)",
            [member],
        )?;
        db.execute("DELETE FROM private_readers WHERE member=?", [member])?;
    }
    if crate::bots::has_table(db, "private_seal_keys")? {
        db.execute("DELETE FROM private_seal_keys WHERE member=?", [member])?;
    }
    crate::private_abilities::forget_member(db, member)?;
    clear_pending(db, member)
}

/// The devices of `member` changed: each conversation they read moves to a
/// new epoch, whose record must be sealed to exactly the devices they have
/// now. A bot reads on its owner's devices, and its owner is a reader. The
/// readers did not change, so neither does the audience version: such an
/// epoch is counted in `private_device_epochs` and left out of it.
fn devices_changed(db: &Connection, member: Id) -> Result<()> {
    if exists(db)? {
        device_epochs_table(db)?;
        db.execute(
            "INSERT INTO private_device_epochs
                SELECT conversation, 1 FROM private_readers WHERE member=?
             ON CONFLICT(conversation) DO UPDATE SET bumps=bumps+1",
            [member],
        )?;
        db.execute(
            "UPDATE private_conversations SET epoch=epoch+1 WHERE id IN (
                SELECT conversation FROM private_readers WHERE member=?)",
            [member],
        )?;
    }
    Ok(())
}

fn device_epochs_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS private_device_epochs (
            conversation BLOB PRIMARY KEY CHECK(length(conversation)=16),
            bumps INTEGER NOT NULL CHECK(bumps>0)
         ) STRICT;",
    )?;
    Ok(())
}

/// Move conversation `id` to a new epoch for a change of its devices alone
/// (abilities that no longer cover its epoch, 8.3): the readers did not
/// change, so neither does the audience version.
pub(crate) fn advance_for_devices(db: &Connection, id: Id) -> Result<()> {
    device_epochs_table(db)?;
    db.execute(
        "INSERT INTO private_device_epochs VALUES(?,1)
         ON CONFLICT(conversation) DO UPDATE SET bumps=bumps+1",
        [id],
    )?;
    advance(db, id)
}

/// The audience version: the epoch less the epochs only devices started. It
/// changes exactly when the readers or bots do.
fn audience_version(db: &Connection, id: Id) -> Result<u64> {
    let epoch = current_epoch(db, id)?;
    if !crate::bots::has_table(db, "private_device_epochs")? {
        return Ok(epoch);
    }
    let bumps: Option<i64> = db
        .query_row(
            "SELECT bumps FROM private_device_epochs WHERE conversation=?",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    epoch
        .checked_sub(counter(bumps.unwrap_or(0))?)
        .ok_or(crate::Error::Invalid)
}

/// A device was revoked: nothing is sealed to it any more, and if it had a
/// seal key, each conversation its member reads moves to a new epoch, so no
/// later epoch's key ever reaches it. Earlier records stay as they were:
/// history stays readable to the devices that held it.
/// `device` of `member` became sealable again (F3 recovery): if it holds a
/// seal key, the member's conversations move to a new epoch.
pub(crate) fn seal_devices_changed(db: &Connection, member: Id, device: Id) -> Result<()> {
    if crate::bots::has_table(db, "private_seal_keys")? {
        let enrolled: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM private_seal_keys WHERE device=?)",
            [device],
            |r| r.get(0),
        )?;
        if enrolled {
            devices_changed(db, member)?;
        }
    }
    Ok(())
}

pub(crate) fn forget_device(db: &Connection, device: Id) -> Result<()> {
    if crate::bots::has_table(db, "private_seal_keys")? {
        let member: Option<Id> = db
            .query_row(
                "SELECT member FROM private_seal_keys WHERE device=?",
                [device],
                |r| r.get(0),
            )
            .optional()?;
        db.execute("DELETE FROM private_seal_keys WHERE device=?", [device])?;
        if let Some(member) = member {
            devices_changed(db, member)?;
        }
    }
    crate::private_abilities::forget_device(db, device)
}

/// A bot was removed: it is in no private conversation any more, and each
/// it was in moves to a new epoch.
pub(crate) fn forget_bot(db: &Connection, bot: Id) -> Result<()> {
    if exists(db)? {
        db.execute(
            "UPDATE private_conversations SET epoch=epoch+1
             WHERE id IN (SELECT conversation FROM private_bots WHERE bot=?)",
            [bot],
        )?;
        db.execute("DELETE FROM private_bots WHERE bot=?", [bot])?;
        db.execute("DELETE FROM private_reads WHERE member=?", [bot])?;
    }
    Ok(())
}

/// The gate double for tests: every reader is cleared.
#[cfg(test)]
pub(crate) struct Cleared;

#[cfg(test)]
impl Authority for Cleared {
    fn reader(&mut self, _: Id) -> std::result::Result<(), Refused> {
        Ok(())
    }
}

/// A keeper double for tests: releases each send to exactly the readers
/// asked, or (`owner_only`) to one reader alone, or not at all.
#[cfg(test)]
pub(crate) struct Released;

#[cfg(test)]
pub(crate) fn test_receipt(r: &Release, readers: Vec<Id>) -> Vec<u8> {
    spaces_core::wire::owner::KeeperReceipt {
        group: r.group,
        message: r.message,
        content: r.content,
        readers,
        head: [0; 32],
        generation: 1,
        position: 0,
        signature: vec![0; 64],
    }
    .encode()
}

#[cfg(test)]
impl Releaser for Released {
    fn release(&mut self, r: &Release) -> std::result::Result<Vec<u8>, ConfirmError> {
        Ok(test_receipt(r, r.readers.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Service, SoftwareKey};
    use spaces_core::wire::owner::KeeperReceipt;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    #[test]
    fn a_pending_removal_refuses_private_reads_and_sends_at_once_until_cleared() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let store = store;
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
        let mina = || store.session(g.group, &key(1)).unwrap();
        mina().send_with(&msg(g.general, 1), None, 1).unwrap();
        let conv = [9; 16];
        let sealed = EpochKey {
            readers: vec![g.owner],
            bots: vec![],
            devices: Vec::new(),
            record: vec![1],
            abilities: None,
        };
        mina()
            .private_start(
                conv,
                g.general,
                Some([1; 16]),
                &[],
                &msg(conv, 2),
                &sealed,
                Some(&mut Released),
            )
            .unwrap();
        let denied = |r: Result<()>| matches!(r, Err(crate::Error::Policy(Denied)));

        store.with(g.group, |db| mark_pending(db, g.owner)).unwrap();
        assert!(denied(
            mina()
                .private_open(conv, 0, Some(&mut crate::private::Cleared))
                .map(|_| ())
        ));
        assert!(denied(
            mina()
                .private_send(conv, 1, &msg(conv, 3), Some(&mut Released))
                .map(|_| ())
        ));
        assert!(denied(mina().private_rekey(conv, 1, &sealed)));
        assert!(mina()
            .private_list(g.general, Some(&mut crate::private::Cleared))
            .unwrap()
            .is_empty());

        // The keeper refused the removal: everything is as before.
        store
            .with(g.group, |db| clear_pending(db, g.owner))
            .unwrap();
        assert_eq!(
            mina()
                .private_open(conv, 0, Some(&mut crate::private::Cleared))
                .unwrap()
                .entries
                .len(),
            1
        );
        assert_eq!(
            mina()
                .private_send(conv, 1, &msg(conv, 3), Some(&mut Released))
                .unwrap(),
            2
        );
    }

    /// A keeper double answering with `f`.
    struct Fake(fn(&Release) -> std::result::Result<Vec<u8>, ConfirmError>);
    impl Releaser for Fake {
        fn release(&mut self, r: &Release) -> std::result::Result<Vec<u8>, ConfirmError> {
            (self.0)(r)
        }
    }

    #[test]
    fn a_reply_is_stored_only_with_a_release_to_every_reader() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let store = store;
        let mina = || store.session(g.group, &key(1)).unwrap();
        let bob = mina()
            .apply(
                [2; 16],
                1,
                spaces_core::Command::Admit {
                    display: "Bob".into(),
                    key: key(2).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        let msg = |channel: Id, id: u8, text: &str| {
            Message {
                group: g.group,
                channel,
                id: [id; 16],
                member: g.owner,
                author: key(1).public_key(),
                created: 1,
                text: text.into(),
            }
            .signed(&key(1))
            .unwrap()
        };
        mina().send_with(&msg(g.general, 1, "hi"), None, 1).unwrap();
        let conv = [9; 16];
        let readers = sorted(&[g.owner, bob]);
        let sealed = EpochKey {
            readers: readers.clone(),
            bots: vec![],
            devices: Vec::new(),
            record: vec![1],
            abilities: None,
        };
        let first = msg(conv, 2, "sealed");
        let start = |keeper: Option<&mut dyn Releaser>| {
            mina().private_start(
                conv,
                g.general,
                Some([1; 16]),
                &[bob],
                &first,
                &sealed,
                keeper,
            )
        };
        // No keeper: the whole start is undone.
        assert!(matches!(start(None), Err(crate::Error::Unconfirmed)));
        assert!(mina()
            .private_list(g.general, Some(&mut crate::private::Cleared))
            .unwrap()
            .is_empty());
        assert_eq!(start(Some(&mut Released)).unwrap(), 1);

        let reply = msg(conv, 3, "c2VhbGVk");
        let send = |keeper: Option<&mut dyn Releaser>| mina().private_send(conv, 1, &reply, keeper);
        // Unconfirmed, the owner's own receipt, a down keeper, a conflict:
        // nothing is stored.
        assert!(matches!(send(None), Err(crate::Error::Unconfirmed)));
        let mut owner_only = Fake(|r| Ok(test_receipt(r, vec![r.readers[0]])));
        assert!(matches!(
            send(Some(&mut owner_only)),
            Err(crate::Error::ReadersChanged)
        ));
        let mut other_bytes = Fake(|r| {
            let mut wrong = r.clone();
            wrong.content = [7; 32];
            Ok(test_receipt(&wrong, r.readers.clone()))
        });
        assert!(matches!(
            send(Some(&mut other_bytes)),
            Err(crate::Error::ReadersChanged)
        ));
        let mut down = Fake(|_| Err(ConfirmError::Unavailable));
        assert!(matches!(
            send(Some(&mut down)),
            Err(crate::Error::Unconfirmed)
        ));
        let mut conflict = Fake(|_| Err(ConfirmError::Conflict));
        assert!(matches!(
            send(Some(&mut conflict)),
            Err(crate::Error::Policy(Conflict))
        ));
        assert_eq!(
            mina()
                .private_open(conv, 0, Some(&mut crate::private::Cleared))
                .unwrap()
                .entries
                .len(),
            1
        );

        // Released to Mina and Bob: stored with its receipt.
        assert_eq!(send(Some(&mut Released)).unwrap(), 2);
        let stored: Vec<u8> = store
            .with(g.group, |db| {
                Ok(db.query_row(
                    "SELECT receipt FROM private_receipts WHERE id=?",
                    [[3u8; 16]],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        let k = KeeperReceipt::decode(&stored).unwrap();
        assert_eq!((k.message, k.readers), ([3; 16], readers));
        assert_eq!(
            k.content,
            send_content(&reply, 1, &sorted(&[g.owner, bob]), &[])
        );
        // The exact retry answers alike, with no keeper call; other bytes
        // under the same ID conflict.
        assert_eq!(send(None).unwrap(), 2);
        let other = msg(conv, 3, "b3RoZXI=");
        assert!(matches!(
            mina().private_send(conv, 1, &other, Some(&mut Released)),
            Err(crate::Error::Policy(Conflict))
        ));
        let receipts: i64 = store
            .with(g.group, |db| {
                Ok(db.query_row("SELECT count(*) FROM private_receipts", [], |r| r.get(0))?)
            })
            .unwrap();
        assert_eq!(receipts, 2);
    }

    /// A gate double: refuses as told, and remembers whom it was asked.
    struct Gate {
        refuse: Option<Refused>,
        asked: Vec<Id>,
    }
    impl Authority for Gate {
        fn reader(&mut self, member: Id) -> std::result::Result<(), Refused> {
            self.asked.push(member);
            self.refuse.map_or(Ok(()), Err)
        }
    }

    #[test]
    fn restricted_reads_are_cleared_by_the_gate_inside_the_read() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let mina = || store.session(g.group, &key(1)).unwrap();
        let admit = |op: u8, rev: u64, n: u8| {
            mina()
                .apply(
                    [op; 16],
                    rev,
                    spaces_core::Command::Admit {
                        display: "Bob".into(),
                        key: key(n).public_key(),
                        admin: false,
                    },
                )
                .unwrap()
                .id
        };
        let bob = admit(2, 1, 2);
        let msg = |channel: Id, id: u8| {
            Message {
                group: g.group,
                channel,
                id: [id; 16],
                member: g.owner,
                author: key(1).public_key(),
                created: 1,
                text: "c2VhbGVk".into(),
            }
            .signed(&key(1))
            .unwrap()
        };
        mina().send_with(&msg(g.general, 1), None, 1).unwrap();
        let conv = [9; 16];
        let sealed = EpochKey {
            readers: sorted(&[g.owner, bob]),
            bots: vec![],
            devices: vec![],
            record: vec![1],
            abilities: None,
        };
        mina()
            .private_start(
                conv,
                g.general,
                Some([1; 16]),
                &[bob],
                &msg(conv, 2),
                &sealed,
                Some(&mut Released),
            )
            .unwrap();
        mina()
            .private_send(conv, 1, &msg(conv, 3), Some(&mut Released))
            .unwrap();
        let as_bob = || store.session(g.group, &key(2)).unwrap();

        // Rights and readers found only on this disk are not enough: no gate,
        // or a gate that cannot confirm now, is cannot_check (D5).
        assert!(matches!(
            as_bob().private_open(conv, 0, None),
            Err(crate::Error::Unconfirmed)
        ));
        assert!(matches!(
            as_bob().private_list(g.general, None),
            Err(crate::Error::Unconfirmed)
        ));
        let mut unsure = Gate {
            refuse: Some(Refused::Unconfirmed),
            asked: vec![],
        };
        assert!(matches!(
            as_bob().private_open(conv, 0, Some(&mut unsure)),
            Err(crate::Error::Unconfirmed)
        ));
        // The gate is asked about the caller's own membership.
        assert_eq!(unsure.asked, [bob]);
        let mut gone = Gate {
            refuse: Some(Refused::Denied),
            asked: vec![],
        };
        assert!(matches!(
            as_bob().private_list(g.general, Some(&mut gone)),
            Err(crate::Error::Policy(Denied))
        ));

        // Cleared: Bob reads the first page.
        let mut ok = Gate {
            refuse: None,
            asked: vec![],
        };
        assert_eq!(
            as_bob()
                .private_open(conv, 0, Some(&mut ok))
                .unwrap()
                .entries
                .len(),
            2
        );
        // Removed between pages: the next page gives him nothing, gate or not.
        mina().private_remove(conv, bob).unwrap();
        assert!(matches!(
            as_bob().private_open(conv, 1, Some(&mut ok)),
            Err(crate::Error::Policy(Denied))
        ));
        assert!(as_bob()
            .private_list(g.general, Some(&mut ok))
            .unwrap()
            .is_empty());

        // He leaves the Group and comes back: a new membership period, and
        // nothing of before comes back with it.
        let rev = mina().view().unwrap().revision;
        mina()
            .apply([3; 16], rev, spaces_core::Command::RemoveMember(bob))
            .unwrap();
        let rev = mina().view().unwrap().revision;
        let again = admit(4, rev, 5);
        assert_ne!(again, bob);
        let as_again = store.session(g.group, &key(5)).unwrap();
        assert!(matches!(
            as_again.private_open(conv, 0, Some(&mut ok)),
            Err(crate::Error::Policy(Denied))
        ));
        assert!(as_again
            .private_list(g.general, Some(&mut ok))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_bot_answers_privately_only_through_an_approval_release() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Service::open(root.path()).unwrap();
        let g = store.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        let mina = || store.session(g.group, &key(1)).unwrap();
        let bot = mina()
            .apply(
                [2; 16],
                1,
                spaces_core::Command::RegisterBot {
                    name: "Helper".into(),
                    key: key(9).public_key(),
                },
            )
            .unwrap()
            .id;
        let msg = |channel: Id, id: u8, author: u8| {
            Message {
                group: g.group,
                channel,
                id: [id; 16],
                member: g.owner,
                author: key(author).public_key(),
                created: 1,
                text: "c2VhbGVk".into(),
            }
            .signed(&key(author))
            .unwrap()
        };
        mina().send_with(&msg(g.general, 1, 1), None, 1).unwrap();
        let conv = [9; 16];
        let sealed = EpochKey {
            readers: vec![g.owner],
            bots: vec![bot],
            devices: vec![],
            record: vec![1],
            abilities: None,
        };
        mina()
            .private_start(
                conv,
                g.general,
                Some([1; 16]),
                &[],
                &msg(conv, 2, 1),
                &sealed,
                Some(&mut Released),
            )
            .unwrap();
        // A bot's private send names no asker whose right the gate could
        // confirm: cannot_check, even with the keeper releasing it.
        let as_bot = store.session(g.group, &key(9)).unwrap();
        assert!(matches!(
            as_bot.private_send(conv, 1, &msg(conv, 3, 9), Some(&mut Released)),
            Err(crate::Error::Unconfirmed)
        ));
        assert_eq!(
            mina()
                .private_open(conv, 0, Some(&mut Cleared))
                .unwrap()
                .entries
                .len(),
            1
        );
    }
}
