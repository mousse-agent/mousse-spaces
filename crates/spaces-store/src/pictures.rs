//! Pictures of people (`spaces_core::wire::pictures`): at most one of each
//! member, signed by them. A new one takes the row of the one before, so its
//! bytes are gone with the same commit. They also go when the member does.
use crate::{Connection, Error, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Deferred};
use spaces_core::{
    wire::{
        pictures::{self, Picture},
        Hash,
    },
    Error::{Denied, Limit},
};

/// Put in `member`'s picture, or take it away. Call in the transaction of
/// their signed command.
pub(crate) fn set(db: &Connection, member: Id, picture: Option<(Picture, Vec<u8>)>) -> Result<()> {
    let Some((picture, bytes)) = picture else {
        return forget(db, member);
    };
    if bytes.len() > pictures::BYTES {
        return Err(Limit.into());
    }
    if pictures::fingerprint(&bytes) != picture.fingerprint || !pictures::takes(&bytes) {
        return Err(Error::Request);
    }
    db.execute(
        "INSERT OR REPLACE INTO member_pictures VALUES(?,?,?,?)",
        params![member, picture.fingerprint, picture.follows, bytes],
    )?;
    Ok(())
}

pub(crate) fn forget(db: &Connection, member: Id) -> Result<()> {
    db.execute("DELETE FROM member_pictures WHERE member=?", [member])?;
    Ok(())
}

impl Session<'_> {
    /// The bytes of `member`'s picture, while it is still the one with this
    /// fingerprint. For people in the Group, never for a bot.
    pub fn picture(&self, member: Id, fingerprint: Hash) -> Result<Vec<u8>> {
        self.transaction(Deferred, |db, actor| {
            if !matches!(actor, Principal::Person { .. }) {
                return Err(Denied.into());
            }
            db.query_row(
                "SELECT bytes FROM member_pictures WHERE member=? AND fingerprint=?",
                params![member, fingerprint],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::Gone)
        })
    }
}
