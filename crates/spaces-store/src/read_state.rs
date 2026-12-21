//! Member-scoped synced read positions. Created lazily so existing Groups
//! need no migration, exempt from `read_only` / `max_bytes`, and clamped to
//! `retention::head` so purged tail messages behave cleanly.
use crate::{retention, Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use spaces_core::Error::Denied;

fn has_table(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='member_reads')",
        [],
        |r| r.get(0),
    )?)
}

fn ensure_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS member_reads (
            member_id BLOB NOT NULL REFERENCES members(id),
            channel_id BLOB NOT NULL REFERENCES channels(id),
            seq INTEGER NOT NULL CHECK(seq >= 0),
            PRIMARY KEY(member_id, channel_id)
        ) STRICT;",
    )?;
    Ok(())
}

/// Read the member's highest recorded read sequence for `channel`, if any.
/// Never creates the table on read.
pub(crate) fn read_seq(db: &Connection, member_id: Id, channel: Id) -> Result<Option<u64>> {
    if !has_table(db)? {
        return Ok(None);
    }
    let val: Option<i64> = db
        .query_row(
            "SELECT seq FROM member_reads WHERE member_id=? AND channel_id=?",
            params![member_id, channel],
            |r| r.get(0),
        )
        .optional()?;
    Ok(val.and_then(|v| u64::try_from(v).ok()))
}

/// Remove synced read positions for one departed member, or all members on delete.
pub(crate) fn clear(db: &Connection, member_id: Option<Id>) -> Result<()> {
    if !has_table(db)? {
        return Ok(());
    }
    match member_id {
        Some(id) => {
            db.execute("DELETE FROM member_reads WHERE member_id=?", [id])?;
        }
        None => {
            db.execute("DELETE FROM member_reads", [])?;
        }
    }
    Ok(())
}

impl Session<'_> {
    /// Monotonically advance the caller member's synced read position in
    /// `channel`, clamped to `retention::head`. Never bumps `space.revision`
    /// and is exempt from `read_only` / `max_bytes`.
    pub fn advance_read(&self, channel: Id, seq: u64) -> Result<(Id, u64)> {
        self.transaction(TransactionBehavior::Immediate, |db, actor| {
            let Principal::Person { id: member_id, .. } = actor else {
                return Err(Denied.into());
            };
            actor.channel(db, channel)?;
            ensure_table(db)?;
            let head = u64::try_from(retention::head(db, channel)?)
                .map_err(|_| crate::Error::Invalid)?;
            let clamped = seq.min(head);
            db.execute(
                "INSERT INTO member_reads(member_id, channel_id, seq) VALUES(?,?,?)
                 ON CONFLICT(member_id, channel_id) DO UPDATE SET seq=max(seq, excluded.seq)",
                params![member_id, channel, clamped as i64],
            )?;
            let updated: i64 = db.query_row(
                "SELECT seq FROM member_reads WHERE member_id=? AND channel_id=?",
                params![member_id, channel],
                |r| r.get(0),
            )?;
            Ok((member_id, u64::try_from(updated).unwrap_or(clamped)))
        })
    }

    /// Read the caller member's synced read positions for `channels`.
    pub fn read_positions(&self, channels: &[Id]) -> Result<(Option<Id>, Vec<u64>)> {
        self.transaction(TransactionBehavior::Deferred, |db, actor| {
            let Principal::Person { id: member_id, .. } = actor else {
                return Ok((None, vec![0; channels.len()]));
            };
            let mut out = Vec::with_capacity(channels.len());
            for &ch in channels {
                actor.channel(db, ch)?;
                out.push(read_seq(db, member_id, ch)?.unwrap_or(0));
            }
            Ok((Some(member_id), out))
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
        let (_, r1) = s_owner.advance_read(g.general, 99).unwrap();
        assert_eq!(r1, 2);
        // Going backwards is ignored (monotonic).
        let (_, r2) = s_owner.advance_read(g.general, 1).unwrap();
        assert_eq!(r2, 2);
        assert_eq!(s_owner.view().unwrap().revision, rev_before);

        // Does not leak to Bob.
        assert_eq!(s_bob.read_positions(&[g.general]).unwrap().1, vec![0]);

        // Advance Bob then remove Bob -> clears Bob's member_reads row.
        assert_eq!(s_bob.advance_read(g.general, 1).unwrap().1, 1);
        s_owner
            .apply([3; 16], 2, Command::RemoveMember(bob_id))
            .unwrap();
        let db = service.database(g.group).unwrap();
        let left: i64 = db
            .query_row(
                "SELECT count(*) FROM member_reads WHERE member_id=?",
                [bob_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    }
}
