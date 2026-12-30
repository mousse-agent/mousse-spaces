//! Long message bodies, Stage L (`parts-v1`, #208; `docs/groups-wire-caps.md`
//! section 6). The body's bytes are an ordinary upload (files'
//! `file_uploads` / `file_chunks`, [`Session::file_begin`]); the send carries
//! the lead-in message, the signed body record and that upload's ID. In the
//! send's transaction the upload must be the sender's own, complete, of the
//! record's length and SHA-256, and the lead-in must be the canonical one of
//! its bytes; else nothing commits. The upload is then attached to the
//! message, so its bytes go with the message on purge or Group deletion
//! (`forget_message_files`), and the record is kept in `message_bodies`.
//!
//! The first stored body raises the Group file's floor to
//! [`crate::version::FLOOR_L`], so no older build serves the lead-in alone as
//! if it were the whole message.
use crate::{bots::has_table, Connection, Error, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::{body::Body, files::CHUNK, Hash, Message},
    Error::*,
};

/// The `idx` of a body's upload in `file_uploads`: past any file entry, so a
/// message's files and its body never share a slot.
const BODY_IDX: i64 = i64::MAX;

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS message_bodies (
    message BLOB PRIMARY KEY CHECK(length(message)=16),
    signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 4096),
    upload BLOB NOT NULL CHECK(length(upload)=16)
) STRICT;
CREATE TRIGGER IF NOT EXISTS forget_message_body AFTER DELETE ON messages
BEGIN
    DELETE FROM message_bodies WHERE message=OLD.id;
END;";

fn integer(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Limit.into())
}
fn counter(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::Invalid)
}

/// A verified body record and the upload holding its bytes.
pub(crate) struct Attach<'a> {
    pub record: Body,
    pub signed: &'a [u8],
    pub upload: Id,
}

impl<'a> Attach<'a> {
    pub(crate) fn verify(
        signed: &'a [u8],
        upload: Id,
        message: &Message,
        digest: Hash,
    ) -> Result<Self> {
        let record = Body::verify(signed, message, digest).map_err(|_| Error::Request)?;
        Ok(Self {
            record,
            signed,
            upload,
        })
    }
}

/// The bytes of an upload, in order.
fn stored(db: &Connection, upload: Id) -> Result<Vec<u8>> {
    let mut q = db.prepare("SELECT bytes FROM file_chunks WHERE upload=? ORDER BY start")?;
    let mut rows = q.query([upload])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.extend_from_slice(&r.get::<_, Vec<u8>>(0)?);
    }
    Ok(out)
}

/// Attach the body's upload to a just inserted message, in the send
/// transaction, after checking it against the record and the lead-in.
pub(crate) fn attach(
    db: &Connection,
    actor: &Principal,
    message: &Message,
    body: &Attach<'_>,
) -> Result<()> {
    let Principal::Person {
        id: member, device, ..
    } = actor
    else {
        return Err(Denied.into());
    };
    if !has_table(db, "file_uploads")? {
        return Err(Error::Request);
    }
    let ok: Option<bool> = db
        .query_row(
            "SELECT member=?1 AND channel=?2 AND message IS NULL AND received=size
                    AND size=?3 AND sha256=?4 AND device IS NOT NULL AND device=?5
             FROM file_uploads WHERE id=?6",
            params![
                member,
                message.channel,
                integer(body.record.length)?,
                body.record.sha256,
                device,
                body.upload
            ],
            |r| r.get(0),
        )
        .optional()?;
    if ok != Some(true) {
        return Err(Error::Request);
    }
    // The lead-in must be the canonical one of exactly these bytes.
    body.record
        .check(&message.text, &stored(db, body.upload)?)
        .map_err(|_| Error::Request)?;
    db.execute(
        "UPDATE file_uploads SET message=?,idx=? WHERE id=?",
        params![message.id, BODY_IDX, body.upload],
    )?;
    db.execute_batch(TABLES)?;
    db.execute(
        "INSERT INTO message_bodies VALUES(?,?,?)",
        params![message.id, body.signed, body.upload],
    )?;
    crate::version::raise(db, crate::version::FLOOR_L)
}

/// The column that returns a message's signed body record, if any, for a
/// query whose `messages` row is named `alias`.
pub(crate) fn record_column(db: &Connection, alias: &str) -> Result<String> {
    Ok(if has_table(db, "message_bodies")? {
        format!("(SELECT signed FROM message_bodies WHERE message={alias}.id)")
    } else {
        "NULL".into()
    })
}

/// Drop every body record, for a deleted Group (its uploads go with files').
pub(crate) fn forget(db: &Connection) -> Result<()> {
    if has_table(db, "message_bodies")? {
        db.execute("DELETE FROM message_bodies", [])?;
    }
    Ok(())
}

/// Bytes of one message's long body, from `offset`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyBytes {
    pub offset: u64,
    pub length: u64,
    pub sha256: Hash,
    /// At most [`CHUNK`] bytes.
    pub data: Vec<u8>,
    pub more: bool,
}

impl Session<'_> {
    /// Bytes of a message's long body, from `offset`. Channel access and the
    /// retention floor are checked in each call's own transaction, as for
    /// the message itself.
    pub fn body_read(&self, channel: Id, message: Id, offset: u64, now: u64) -> Result<BodyBytes> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            if !has_table(db, "message_bodies")? {
                return Err(Error::Gone);
            }
            let row = db
                .query_row(
                    "SELECT m.channel,m.seq,b.signed,b.upload FROM messages m
                     JOIN message_bodies b ON b.message=m.id WHERE m.id=?",
                    [message],
                    |r| {
                        Ok((
                            r.get::<_, Id>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, Id>(3)?,
                        ))
                    },
                )
                .optional()?;
            // Another channel's message, or one without a body, reads as missing.
            let Some((_, seq, signed, upload)) = row.filter(|(c, ..)| *c == channel) else {
                return Err(Error::Gone);
            };
            if counter(seq)? <= crate::retention::floor(db, channel, now)? {
                return Err(Error::Gone);
            }
            let (length, sha256) = Body::stored(&signed).map_err(|_| Error::Invalid)?;
            if offset > length {
                return Err(Error::Request);
            }
            let data = if offset == length {
                Vec::new()
            } else {
                let (start, bytes) = db.query_row(
                    "SELECT start,bytes FROM file_chunks WHERE upload=? AND start<=?
                     ORDER BY start DESC LIMIT 1",
                    params![upload, integer(offset)?],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
                )?;
                let from = usize::try_from(offset - counter(start)?).map_err(|_| Error::Invalid)?;
                let data = bytes.get(from..).ok_or(Error::Invalid)?;
                data[..data.len().min(CHUNK)].to_vec()
            };
            let more = offset + (data.len() as u64) < length;
            Ok(BodyBytes {
                offset,
                length,
                sha256,
                data,
                more,
            })
        })
    }
}
