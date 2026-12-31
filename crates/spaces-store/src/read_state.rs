//! How far each person has read, on all their devices: in a channel's main
//! list, and in the replies to one message. Exempt from `read_only` and
//! `max_bytes`, never bumps the Group's revision.
//!
//! The same row says whether they follow those replies, so that new ones
//! count as unread for them: they wrote the message, wrote there, or were
//! named there.
use crate::{
    current::{counter, integer},
    retention, unread, Connection, Id, Principal, Result, Session,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::Error::Denied;

/// How a list is stored: the message replied to, empty for the main list.
pub(crate) fn list(parent: &Option<Id>) -> &[u8] {
    parent.as_ref().map_or(&[], |id| id)
}

/// The last number `member` read in a list, and whether they follow it.
pub(crate) fn place(
    db: &Connection,
    member: Id,
    channel: Id,
    parent: Option<Id>,
) -> Result<Option<(u64, bool)>> {
    let row: Option<(i64, bool)> = db
        .prepare_cached(
            "SELECT seq,following FROM read_places WHERE channel=? AND parent=? AND member=?",
        )?
        .query_row(params![channel, list(&parent), member], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    row.map(|(seq, following)| Ok((counter(seq)?, following)))
        .transpose()
}

/// A person follows the replies to `parent` from the reply `seq` on.
pub(crate) fn follow(db: &Connection, member: Id, channel: Id, parent: Id, seq: i64) -> Result<()> {
    db.execute(
        "INSERT INTO read_places(member,channel,parent,seq,following)
         SELECT id,?2,?3,?4-1,1 FROM members WHERE id=?1 AND active
         ON CONFLICT(channel,parent,member) DO UPDATE
            SET seq=max(seq,excluded.seq),following=1 WHERE NOT following",
        params![member, channel, parent, seq],
    )?;
    Ok(())
}

/// Forget the places of one departed member, or all of a deleted Group.
pub(crate) fn clear(db: &Connection, member: Option<Id>) -> Result<()> {
    match member {
        Some(id) => db.execute("DELETE FROM read_places WHERE member=?", [id])?,
        None => db.execute("DELETE FROM read_places", [])?,
    };
    Ok(())
}

/// Forget the places in replies that all expire with the messages of
/// `channel` up to `seq`. Call it before those are deleted.
pub(crate) fn expire(db: &Connection, channel: Id, seq: i64) -> Result<()> {
    db.execute(
        "DELETE FROM read_places WHERE channel=?1
         AND parent IN (SELECT parent FROM messages
            WHERE channel=?1 AND seq<=?2 AND parent IS NOT NULL)
         AND NOT EXISTS(SELECT 1 FROM messages m WHERE m.parent=read_places.parent AND m.seq>?2)",
        params![channel, seq],
    )?;
    Ok(())
}

/// Where a person's place in a list is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadPlace {
    pub member: Id,
    pub seq: u64,
    /// Still unread there. `None`: replies that don't count for them.
    pub unread: Option<u64>,
}

impl Session<'_> {
    /// Move the caller's place in the main list of `channel`, or in the
    /// replies to `parent`, forward to `seq`, at most to the newest there.
    pub fn advance_read(&self, channel: Id, parent: Option<Id>, seq: u64) -> Result<ReadPlace> {
        self.transaction(TransactionBehavior::Immediate, |db, actor| {
            let Principal::Person { id: member, .. } = actor else {
                return Err(Denied.into());
            };
            actor.channel(db, channel)?;
            let head = match parent {
                None => retention::head(db, channel)?,
                Some(parent) => db.query_row(
                    "SELECT coalesce(max(seq),0) FROM messages WHERE parent=? AND +channel=?",
                    [parent, channel],
                    |r| r.get(0),
                )?,
            };
            let (at, following) = place(db, member, channel, parent)?.unwrap_or_default();
            let seq = seq.min(counter(head)?).max(at);
            if seq > at {
                // A new row: its number says that this move is the newest.
                db.execute(
                    "INSERT OR REPLACE INTO read_places(member,channel,parent,seq,following)
                     VALUES(?,?,?,?,?)",
                    params![member, channel, list(&parent), integer(seq)?, following],
                )?;
            }
            let floor = retention::floor(db, channel, retention::now())?;
            Ok(ReadPlace {
                member,
                seq,
                unread: match parent {
                    None => Some(unread::main(db, member, channel, seq.max(floor))?),
                    Some(parent) => unread::replies(db, member, channel, parent, floor)?,
                },
            })
        })
    }

    /// The caller's places in the main lists of `channels`.
    pub fn read_positions(&self, channels: &[Id]) -> Result<(Option<Id>, Vec<u64>)> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            let Principal::Person { id: member, .. } = actor else {
                return Ok((None, vec![0; channels.len()]));
            };
            let mut out = Vec::with_capacity(channels.len());
            for &channel in channels {
                actor.channel(db, channel)?;
                out.push(place(db, member, channel, None)?.unwrap_or_default().0);
            }
            Ok((Some(member), out))
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{Service, SoftwareKey};
    use spaces_core::Command;

    #[test]
    fn advance_read_is_monotonic_clamped_member_scoped_and_clears_on_remove() {
        let dir = tempfile::tempdir().unwrap();
        let owner = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let bob = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let mut service = Service::open(dir.path()).unwrap();
        let g = service.create(&owner, [1; 16], "Atlas", "Ada").unwrap();
        let s_owner = service.session(g.group, &owner).unwrap();
        let bob_id = s_owner
            .apply(
                [2; 16],
                1,
                Command::Admit {
                    display: "Bob".into(),
                    key: bob.public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        // Post two messages in general.
        let s_bob = service.session(g.group, &bob).unwrap();
        let msg = |id: u8, text: &str| {
            spaces_core::wire::Message {
                group: g.group,
                id: [id; 16],
                channel: g.general,
                member: g.owner,
                author: owner.public_key(),
                created: 1,
                text: text.into(),
            }
            .signed(&owner)
        };
        s_owner.send(&msg(10, "one").unwrap(), 1).unwrap();
        s_owner.send(&msg(11, "two").unwrap(), 2).unwrap();

        // Advance past head clamps to 2 and does not bump revision.
        let rev_before = s_owner.view().unwrap().revision;
        assert_eq!(s_owner.advance_read(g.general, None, 99).unwrap().seq, 2);
        // Going backwards is ignored (monotonic).
        assert_eq!(s_owner.advance_read(g.general, None, 1).unwrap().seq, 2);
        assert_eq!(s_owner.view().unwrap().revision, rev_before);

        // Does not leak to Bob.
        assert_eq!(s_bob.read_positions(&[g.general]).unwrap().1, vec![0]);

        // Advance Bob then remove Bob -> clears Bob's place.
        assert_eq!(s_bob.advance_read(g.general, None, 1).unwrap().seq, 1);
        s_owner
            .apply([3; 16], 2, Command::RemoveMember(bob_id))
            .unwrap();
        let db = service.database(g.group).unwrap();
        let left: i64 = db
            .query_row(
                "SELECT count(*) FROM read_places WHERE member=?",
                [bob_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    }
}
