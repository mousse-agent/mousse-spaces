//! Files of Group channel messages (`files-v1`, D3): the bytes live in the
//! Group's own file, so backup, move, restore, quota and deletion cover
//! them with no new path.
//!
//! A member uploads each file first (`file_uploads`, `file_chunks`), then
//! sends the message with its signed file record and the upload IDs in
//! record order. The send attaches the uploads to the message in its own
//! transaction, only when each is complete and matches the record; else
//! nothing commits. Unattached uploads with no progress for
//! [`UPLOAD_TTL`] go. Attached ones go with their message (retention purge,
//! Group deletion) through the `forget_message_files` trigger.
//!
//! The tables come with first use, like the bot tables, so existing Groups
//! work unchanged until someone sends a file.
use crate::{bots::has_table, Connection, Error, Id, Principal, Result, Session};
use rusqlite::{
    params, OptionalExtension,
    TransactionBehavior::{Deferred, Immediate},
};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        files::{self, MessageFiles, CHUNK},
        Hash, Message, MAX,
    },
    Error::*,
};

/// Whether a Group file can be raised to the format floor that keeps
/// older builds from opening a file with message files (#152, Stage W lane,
/// which owns the mechanism and its value). Until then no file record is
/// written outside tests: the server offers `files-v1` only when this is
/// true. The `files-unfloored` feature, for tests only, says yes.
pub fn files_floor_available() -> bool {
    cfg!(feature = "files-unfloored")
}

/// Raise the Group file to the files format floor, in the transaction that
/// stores its first file record. A no-op until the W lane's floor lands;
/// its single call site is [`attach`].
fn raise_files_floor(_db: &Connection) -> Result<()> {
    Ok(())
}

/// An upload with no progress for this long goes (D6).
pub const UPLOAD_TTL: u64 = 24 * 60 * 60 * 1000;

/// Where an upload stands: the bytes stored so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upload {
    pub id: Id,
    pub offset: u64,
    pub complete: bool,
}

/// Bytes of one file of one message, from `offset`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileBytes {
    pub offset: u64,
    pub size: u64,
    pub sha256: Hash,
    /// At most [`CHUNK`] bytes.
    pub data: Vec<u8>,
    pub more: bool,
}

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS file_uploads (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    member BLOB NOT NULL CHECK(length(member)=16),
    device BLOB CHECK(device IS NULL OR length(device)=16),
    channel BLOB NOT NULL CHECK(length(channel)=16),
    sha256 BLOB NOT NULL CHECK(length(sha256)=32),
    size INTEGER NOT NULL CHECK(size>=0),
    name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 255),
    type TEXT NOT NULL CHECK(length(CAST(type AS BLOB)) BETWEEN 3 AND 127),
    received INTEGER NOT NULL CHECK(received BETWEEN 0 AND size),
    touched INTEGER NOT NULL CHECK(touched>=0),
    message BLOB CHECK(message IS NULL OR length(message)=16),
    idx INTEGER CHECK((message IS NULL)=(idx IS NULL) AND (idx IS NULL OR idx>=0)),
    UNIQUE(message,idx)
) STRICT;
CREATE INDEX IF NOT EXISTS file_uploads_resume
    ON file_uploads(member,channel,sha256,size) WHERE message IS NULL;
CREATE INDEX IF NOT EXISTS file_uploads_idle ON file_uploads(touched) WHERE message IS NULL;
CREATE TABLE IF NOT EXISTS file_chunks (
    upload BLOB NOT NULL CHECK(length(upload)=16),
    start INTEGER NOT NULL CHECK(start>=0),
    bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 131072),
    PRIMARY KEY(upload,start)
) STRICT;
CREATE TABLE IF NOT EXISTS message_files (
    message BLOB PRIMARY KEY CHECK(length(message)=16),
    signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 163840)
) STRICT;
CREATE TRIGGER IF NOT EXISTS forget_message_files AFTER DELETE ON messages
BEGIN
    DELETE FROM file_chunks WHERE upload IN (SELECT id FROM file_uploads WHERE message=OLD.id);
    DELETE FROM file_uploads WHERE message=OLD.id;
    DELETE FROM message_files WHERE message=OLD.id;
END;";

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(TABLES)?;
    migrate(db)
}

/// Tables made before uploads were per device gain the column; their rows
/// have none and resume, take parts or attach for no device.
fn migrate(db: &Connection) -> Result<()> {
    let has: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('file_uploads') WHERE name='device')",
        [],
        |r| r.get(0),
    )?;
    if !has {
        db.execute_batch(
            "ALTER TABLE file_uploads ADD COLUMN device BLOB
             CHECK(device IS NULL OR length(device)=16)",
        )?;
    }
    Ok(())
}

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}
fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::Invalid)
}

/// Only people upload: a bot never sends files.
/// The uploading member and device. An upload belongs to one device: a
/// member's other device never resumes, extends or sends it.
fn uploader(actor: &Principal) -> Result<(Id, Id)> {
    match actor {
        Principal::Person { id, device, .. } => Ok((*id, *device)),
        Principal::Bot(_) => Err(Denied.into()),
    }
}

/// Drop unattached uploads idle for [`UPLOAD_TTL`].
fn expire(db: &Connection, now: u64) -> Result<()> {
    let cut = integer(now.saturating_sub(UPLOAD_TTL))?;
    db.execute(
        "DELETE FROM file_chunks WHERE upload IN
            (SELECT id FROM file_uploads WHERE message IS NULL AND touched<?)",
        [cut],
    )?;
    db.execute(
        "DELETE FROM file_uploads WHERE message IS NULL AND touched<?",
        [cut],
    )?;
    Ok(())
}

fn forget_upload(db: &Connection, id: Id) -> Result<()> {
    db.execute("DELETE FROM file_chunks WHERE upload=?", [id])?;
    db.execute("DELETE FROM file_uploads WHERE id=?", [id])?;
    Ok(())
}

/// SHA-256 of an upload's stored bytes, in order.
fn stored_hash(db: &Connection, id: Id) -> Result<Hash> {
    let mut q = db.prepare("SELECT bytes FROM file_chunks WHERE upload=? ORDER BY start")?;
    let mut rows = q.query([id])?;
    let mut hash = Sha256::new();
    while let Some(r) = rows.next()? {
        hash.update(r.get::<_, Vec<u8>>(0)?);
    }
    Ok(hash.finalize().into())
}

/// The outcome of a part. A hash mismatch forgets the upload and an idle
/// one expires; both must commit even though the caller gets an error.
enum Part {
    Stored(Upload),
    Mismatch,
    Gone,
}

impl Session<'_> {
    /// Start or resume one file. The same member, channel, SHA-256 and size
    /// return the same unattached upload and the bytes it already stored.
    #[allow(clippy::too_many_arguments)]
    pub fn file_begin(
        &self,
        channel: Id,
        name: &str,
        r#type: &str,
        size: u64,
        sha256: Hash,
        now: u64,
    ) -> Result<Upload> {
        if !files::valid_name(name) || !files::valid_type(r#type) || size > MAX {
            return Err(Error::Request);
        }
        // An empty file is complete at once, so its hash is checked here.
        let empty: Hash = Sha256::digest(b"").into();
        if size == 0 && sha256 != empty {
            return Err(Error::Request);
        }
        self.transaction(Immediate, |db, actor| {
            let (member, device) = uploader(&actor)?;
            actor.channel(db, channel)?;
            crate::channel_prefs::check_post(db, &actor, channel)?;
            tables(db)?;
            expire(db, now)?;
            let prior = db
                .query_row(
                    "SELECT id,received FROM file_uploads WHERE message IS NULL
                     AND member=? AND device=? AND channel=? AND sha256=? AND size=? AND name=? AND type=?",
                    params![member, device, channel, sha256, integer(size)?, name, r#type],
                    |r| Ok((r.get::<_, Id>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()?;
            let (id, received) = match prior {
                Some((id, received)) => {
                    db.execute(
                        "UPDATE file_uploads SET touched=? WHERE id=?",
                        params![integer(now)?, id],
                    )?;
                    (id, counter(received)?)
                }
                None => {
                    let id = crate::random_id()?;
                    db.execute(
                        "INSERT INTO file_uploads(id,member,device,channel,sha256,size,name,type,received,touched)
                         VALUES(?,?,?,?,?,?,?,?,0,?)",
                        params![id, member, device, channel, sha256, integer(size)?, name, r#type, integer(now)?],
                    )?;
                    (id, 0)
                }
            };
            Ok(Upload {
                id,
                offset: received,
                complete: received == size,
            })
        })
    }

    /// Store the next bytes of an upload. `offset` must be where the stored
    /// bytes end. A part sent again after a lost reply (the same bytes at the
    /// same offset) answers where the upload stands and stores nothing.
    pub fn file_part(&self, upload: Id, offset: u64, data: &[u8], now: u64) -> Result<Upload> {
        if data.is_empty() || data.len() > CHUNK {
            return Err(Error::Request);
        }
        let part = self.transaction(Immediate, |db, actor| {
            let (member, device) = uploader(&actor)?;
            if !has_table(db, "file_uploads")? {
                return Err(Error::Gone);
            }
            migrate(db)?;
            expire(db, now)?;
            let row = db
                .query_row(
                    "SELECT member,channel,size,received,sha256,message IS NOT NULL,
                            device IS NOT NULL AND device=?2
                     FROM file_uploads WHERE id=?1",
                    params![upload, device],
                    |r| {
                        Ok((
                            r.get::<_, Id>(0)?,
                            r.get::<_, Id>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, Hash>(4)?,
                            r.get::<_, bool>(5)?,
                            r.get::<_, bool>(6)?,
                        ))
                    },
                )
                .optional()?;
            let Some((owner, channel, size, received, sha256, attached, same_device)) = row else {
                return Ok(Part::Gone);
            };
            if owner != member || !same_device {
                return Err(Denied.into());
            }
            // Access lost while uploading ends the upload's progress.
            actor.channel(db, channel)?;
            crate::channel_prefs::check_post(db, &actor, channel)?;
            let (size, received) = (counter(size)?, counter(received)?);
            let state = |received| Upload {
                id: upload,
                offset: received,
                complete: received == size,
            };
            if attached {
                return Err(Error::Request);
            }
            if offset < received {
                let same: Option<bool> = db
                    .query_row(
                        "SELECT bytes=? FROM file_chunks WHERE upload=? AND start=?",
                        params![data, upload, integer(offset)?],
                        |r| r.get(0),
                    )
                    .optional()?;
                return match same {
                    Some(true) => Ok(Part::Stored(state(received))),
                    _ => Err(Error::Request),
                };
            }
            let end = offset
                .checked_add(data.len() as u64)
                .ok_or(Error::Request)?;
            if offset != received || end > size {
                return Err(Error::Request);
            }
            db.execute(
                "INSERT INTO file_chunks VALUES(?,?,?)",
                params![upload, integer(offset)?, data],
            )?;
            db.execute(
                "UPDATE file_uploads SET received=?,touched=? WHERE id=?",
                params![integer(end)?, integer(now)?, upload],
            )?;
            // The stored bytes never change once complete, so the hash is
            // checked once, here, and a send only needs `received=size`.
            if end == size && stored_hash(db, upload)? != sha256 {
                forget_upload(db, upload)?;
                return Ok(Part::Mismatch);
            }
            // No quota refuses file bytes (owner decision): `CHARGES` only
            // reports them. A full or failing disk is `storage_unavailable`.
            Ok(Part::Stored(state(end)))
        })?;
        match part {
            Part::Stored(upload) => Ok(upload),
            Part::Mismatch => Err(Error::Request),
            Part::Gone => Err(Error::Gone),
        }
    }

    /// Bytes of file `index` of a message, from `offset`. Channel access, the
    /// retention floor and, for a bot, that the message mentions it, are
    /// checked in each call's own transaction.
    pub fn file_read(
        &self,
        channel: Id,
        message: Id,
        index: u64,
        offset: u64,
        now: u64,
    ) -> Result<FileBytes> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            if !has_table(db, "message_files")? {
                return Err(Error::Gone);
            }
            let row = db
                .query_row(
                    "SELECT channel,seq FROM messages WHERE id=?",
                    [message],
                    |r| Ok((r.get::<_, Id>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()?;
            // Another channel's message reads as missing, not as denied.
            let Some((_, seq)) = row.filter(|(c, _)| *c == channel) else {
                return Err(Error::Gone);
            };
            if counter(seq)? <= crate::retention::floor(db, channel, now)? {
                return Err(Error::Gone);
            }
            // A bot gets the files of the message that asked it, and no others.
            if let Principal::Bot(bot) = actor {
                let asked = has_table(db, "mentions")?
                    && db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM mentions WHERE message=? AND bot=?)",
                        params![message, bot],
                        |r| r.get::<_, bool>(0),
                    )?;
                if !asked {
                    return Err(Denied.into());
                }
            }
            // Entry `index` of the record names the bytes; any upload of this
            // message with that hash and size holds them, since one upload
            // may stand for several entries (the same file twice).
            let record: Vec<u8> = db.query_row(
                "SELECT signed FROM message_files WHERE message=?",
                [message],
                |r| r.get(0),
            )?;
            let entries = MessageFiles::stored_files(&record).map_err(|_| Error::Invalid)?;
            let entry = usize::try_from(index)
                .ok()
                .and_then(|i| entries.get(i))
                .ok_or(Error::Request)?;
            let (size, sha256) = (entry.size, entry.sha256);
            let upload: Id = db
                .query_row(
                    "SELECT id FROM file_uploads WHERE message=? AND sha256=? AND size=? LIMIT 1",
                    params![message, sha256, integer(size)?],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::Invalid)?;
            if offset > size {
                return Err(Error::Request);
            }
            let data = if offset == size {
                Vec::new()
            } else {
                let (start, bytes) = db.query_row(
                    "SELECT start,bytes FROM file_chunks WHERE upload=? AND start<=?
                     ORDER BY start DESC LIMIT 1",
                    params![upload, integer(offset)?],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
                )?;
                let from = usize::try_from(offset - counter(start)?).map_err(|_| Error::Invalid)?;
                bytes.get(from..).ok_or(Error::Invalid)?.to_vec()
            };
            let more = offset + (data.len() as u64) < size;
            Ok(FileBytes {
                offset,
                size,
                sha256,
                data,
                more,
            })
        })
    }
}

/// A verified file record and the uploads it names, in record order.
pub(crate) struct Attach<'a> {
    pub record: MessageFiles,
    pub signed: &'a [u8],
    pub uploads: &'a [Id],
}

impl<'a> Attach<'a> {
    pub(crate) fn verify(
        signed: &'a [u8],
        uploads: &'a [Id],
        message: &Message,
        digest: Hash,
    ) -> Result<Self> {
        let record = MessageFiles::verify(signed, message, digest).map_err(|_| Error::Request)?;
        // The same upload may stand for several entries: the same file
        // attached twice, each entry with its own name and type.
        if uploads.len() != record.files.len() {
            return Err(Error::Request);
        }
        Ok(Self {
            record,
            signed,
            uploads,
        })
    }
}

/// The digest of a message's stored file record, compared on a retry. D5:
/// once #152's identity lands, [`files::identity_slot`] carries this instead.
pub(crate) fn stored_digest(db: &Connection, message: Id) -> Result<Option<Hash>> {
    if !has_table(db, "message_files")? {
        return Ok(None);
    }
    let raw: Option<Vec<u8>> = db
        .query_row(
            "SELECT signed FROM message_files WHERE message=?",
            [message],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(raw) = raw {
        return Ok(Some(
            MessageFiles::digest(&raw).map_err(|_| Error::Invalid)?,
        ));
    }
    // Purged: the digest kept for it, so a retry still compares.
    if !has_table(db, "purged_file_records")? {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT digest FROM purged_file_records WHERE message=?",
            [message],
            |r| r.get(0),
        )
        .optional()?)
}

/// Before retention deletes a channel's messages up to `upto`: keep each
/// file record's content digest beside the message's tombstone
/// (`purged_messages`), so an exact retry of a purged file message still
/// answers its first receipt and a changed one still conflicts. The record
/// and the bytes go with the message.
pub(crate) fn keep_purged(db: &Connection, channel: Id, upto: i64) -> Result<()> {
    if !has_table(db, "message_files")? {
        return Ok(());
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS purged_file_records (
            message BLOB PRIMARY KEY CHECK(length(message)=16),
            digest BLOB NOT NULL CHECK(length(digest)=32)
         ) STRICT;",
    )?;
    let rows: Vec<(Id, Vec<u8>)> = db
        .prepare(
            "SELECT f.message,f.signed FROM message_files f JOIN messages m ON m.id=f.message
             WHERE m.channel=? AND m.seq<=?",
        )?
        .query_map(params![channel, upto], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (message, signed) in rows {
        let digest = MessageFiles::digest(&signed).map_err(|_| Error::Invalid)?;
        db.execute(
            "INSERT OR IGNORE INTO purged_file_records VALUES(?,?)",
            params![message, digest],
        )?;
    }
    Ok(())
}

/// Move the uploads to a just inserted message, in the send transaction.
/// Every upload must be the sender's own, in this channel, unattached,
/// complete and match its record entry; else the whole send rolls back.
pub(crate) fn attach(
    db: &Connection,
    actor: &Principal,
    message: &Message,
    files: &Attach<'_>,
    now: u64,
) -> Result<()> {
    let (member, device) = uploader(actor)?;
    if !has_table(db, "file_uploads")? {
        return Err(Error::Request);
    }
    migrate(db)?;
    expire(db, now)?;
    for (idx, (upload, file)) in files.uploads.iter().zip(&files.record.files).enumerate() {
        // Unattached, or attached to this message by an earlier entry.
        let ok: Option<bool> = db
            .query_row(
                "SELECT member=?1 AND channel=?2 AND (message IS NULL OR message=?3)
                        AND received=size AND size=?4 AND sha256=?5
                        AND device IS NOT NULL AND device=?7
                 FROM file_uploads WHERE id=?6",
                params![
                    member,
                    message.channel,
                    message.id,
                    integer(file.size)?,
                    file.sha256,
                    upload,
                    device
                ],
                |r| r.get(0),
            )
            .optional()?;
        if ok != Some(true) {
            return Err(Error::Request);
        }
        // `idx` is the first entry the upload stands for.
        db.execute(
            "UPDATE file_uploads SET message=?,idx=? WHERE id=? AND message IS NULL",
            params![message.id, integer(idx as u64)?, upload],
        )?;
    }
    raise_files_floor(db)?;
    db.execute(
        "INSERT INTO message_files VALUES(?,?)",
        params![message.id, files.signed],
    )?;
    Ok(())
}

/// The column that returns a message's signed file record, if any, for a
/// query whose `messages` row is named `alias`.
pub(crate) fn record_column(db: &Connection, alias: &str) -> Result<String> {
    Ok(if has_table(db, "message_files")? {
        format!("(SELECT signed FROM message_files WHERE message={alias}.id)")
    } else {
        "NULL".into()
    })
}

/// [`record_column`] for a history read by `actor`. A bot gets a message's
/// file record only when that message mentions it, the same rule as for
/// its bytes ([`Session::file_read`]); people get every record.
pub(crate) fn record_column_for(db: &Connection, alias: &str, actor: &Principal) -> Result<String> {
    let Principal::Bot(bot) = actor else {
        return record_column(db, alias);
    };
    Ok(
        if has_table(db, "message_files")? && has_table(db, "mentions")? {
            format!(
                "(SELECT signed FROM message_files WHERE message={alias}.id AND EXISTS(
                    SELECT 1 FROM mentions WHERE mentions.message={alias}.id
                    AND mentions.bot=x'{}'))",
                hex::encode(bot)
            )
        } else {
            "NULL".into()
        },
    )
}

/// Drop every upload, for a deleted Group whose messages are gone.
pub(crate) fn forget(db: &Connection) -> Result<()> {
    if has_table(db, "file_uploads")? {
        db.execute_batch(
            "DELETE FROM file_chunks; DELETE FROM file_uploads; DELETE FROM message_files;",
        )?;
    }
    if has_table(db, "purged_file_records")? {
        db.execute("DELETE FROM purged_file_records", [])?;
    }
    Ok(())
}

/// Logical bytes of the file tables, as `usage::CHARGES` counts them.
pub(crate) fn usage_bytes(db: &Connection) -> Result<i64> {
    let mut total = 0;
    for (table, sql) in [
        (
            "file_uploads",
            "SELECT coalesce(sum(271 + length(CAST(name AS BLOB))),0) FROM file_uploads",
        ),
        (
            "file_chunks",
            "SELECT coalesce(sum(24 + length(bytes)),0) FROM file_chunks",
        ),
        (
            "message_files",
            "SELECT coalesce(sum(16 + length(signed)),0) FROM message_files",
        ),
    ] {
        if has_table(db, table)? {
            total += db.query_row(sql, [], |r| r.get::<_, i64>(0))?;
        }
    }
    Ok(total)
}
