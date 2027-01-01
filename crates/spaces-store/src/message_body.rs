//! Long message bodies, Stage L (`parts-v1`, #208; `docs/groups-wire-caps.md`
//! section 6). The body's bytes are an ordinary upload (files'
//! `file_uploads` / `file_chunks`, [`Session::file_begin`]); the send carries
//! the lead-in message, the signed body record and that upload's ID. In the
//! send's transaction the upload must be the sender's own, complete, of the
//! record's length and SHA-256, and the lead-in must be the canonical one of
//! its bytes; else nothing commits. The upload is then attached to the
//! message, so its bytes go with the message, and the record is kept in
//! `message_bodies`.
use crate::{Connection, Error, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::{body::Body, files::CHUNK, Hash, Message},
    Error::*,
};

/// The `idx` of a body's upload in `file_uploads`: past any file entry, so a
/// message's files and its body never share a slot.
const BODY_IDX: i64 = i64::MAX;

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

/// Attach a complete upload of the caller's own device as the long body of
/// `message`, in place of the one it had, if it has this length and hash.
/// Returns its bytes, for the caller to check.
pub(crate) fn claim(
    db: &Connection,
    actor: &Principal,
    channel: Id,
    message: Id,
    upload: Id,
    length: u64,
    sha256: Hash,
) -> Result<Vec<u8>> {
    let Principal::Person {
        id: member, device, ..
    } = actor
    else {
        return Err(Denied.into());
    };
    let ok: Option<bool> = db
        .query_row(
            "SELECT member=?1 AND channel=?2 AND message IS NULL AND received=size
                    AND size=?3 AND sha256=?4 AND device IS NOT NULL AND device=?5
             FROM file_uploads WHERE id=?6",
            params![member, channel, integer(length)?, sha256, device, upload],
            |r| r.get(0),
        )
        .optional()?;
    if ok != Some(true) {
        return Err(Error::Request);
    }
    forget(db, message)?;
    db.execute(
        "UPDATE file_uploads SET message=?,idx=? WHERE id=?",
        params![message, BODY_IDX, upload],
    )?;
    stored(db, upload)
}

/// Drop a message's long body, for one with other words now.
pub(crate) fn forget(db: &Connection, message: Id) -> Result<()> {
    db.execute(
        "DELETE FROM file_chunks WHERE upload IN
            (SELECT id FROM file_uploads WHERE message=? AND idx=?)",
        params![message, BODY_IDX],
    )?;
    db.execute(
        "DELETE FROM file_uploads WHERE message=? AND idx=?",
        params![message, BODY_IDX],
    )?;
    db.execute("DELETE FROM message_bodies WHERE message=?", [message])?;
    Ok(())
}

/// Attach the body's upload to a just inserted message, in the send
/// transaction, after checking it against the record and the lead-in.
pub(crate) fn attach(
    db: &Connection,
    actor: &Principal,
    message: &Message,
    body: &Attach<'_>,
) -> Result<()> {
    let bytes = claim(
        db,
        actor,
        message.channel,
        message.id,
        body.upload,
        body.record.length,
        body.record.sha256,
    )?;
    // The lead-in must be the canonical one of exactly these bytes.
    body.record
        .check(&message.text, &bytes)
        .map_err(|_| Error::Request)?;
    db.execute(
        "INSERT INTO message_bodies VALUES(?,?,?)",
        params![message.id, body.signed, body.upload],
    )?;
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
    /// Bytes of a message's long body as it stands now, from `offset`. Channel access and the
    /// retention floor are checked in each call's own transaction, as for
    /// the message itself.
    pub fn body_read(&self, channel: Id, message: Id, offset: u64, now: u64) -> Result<BodyBytes> {
        self.transaction(Deferred, |db, actor| {
            actor.channel(db, channel)?;
            let row = db
                .query_row(
                    "SELECT m.channel,m.seq,u.id,u.size,u.sha256 FROM messages m
                     JOIN file_uploads u ON u.message=m.id AND u.idx=? WHERE m.id=?",
                    params![BODY_IDX, message],
                    |r| {
                        Ok((
                            r.get::<_, Id>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, Id>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, Hash>(4)?,
                        ))
                    },
                )
                .optional()?;
            // Another channel's message, or one without a body, reads as missing.
            let Some((_, seq, upload, length, sha256)) = row.filter(|(c, ..)| *c == channel) else {
                return Err(Error::Gone);
            };
            if counter(seq)? <= crate::retention::floor(db, channel, now)? {
                return Err(Error::Gone);
            }
            let length = counter(length)?;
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
