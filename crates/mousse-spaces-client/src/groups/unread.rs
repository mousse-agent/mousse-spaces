//! What is unread in each channel's main list, counted by the server: it
//! leaves out what this member wrote on any device.
use super::{awaiting_baseline, Binding};
use crate::Result;
use rusqlite::Connection;
use spaces_client::{ChannelSummary, Client};
use spaces_core::{wire::directory::ID_PAGE, Id};
use std::collections::HashMap;

/// Unread by channel. One that is not here has nothing.
pub(super) type Counts = HashMap<Id, u64>;

/// What this device has read in each channel of one Group, taken before the
/// directory is read so no database handle is held across the network.
pub(super) struct Local {
    positions: HashMap<Id, u64>,
    /// A newly enrolled device starts each channel it has no position in at
    /// its head (see `summary`).
    baseline: bool,
}

impl Local {
    pub(super) fn read(db: &Connection, handle: &str) -> Result<Self> {
        let mut rows = db.prepare("SELECT channel,head FROM positions WHERE scope=?")?;
        let positions = rows
            .query_map([handle], |r| Ok((r.get::<_, Id>(0)?, r.get::<_, i64>(1)?)))?
            .map(|row| row.map(|(id, head)| (id, u64::try_from(head).unwrap_or(0))))
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self {
            positions,
            baseline: awaiting_baseline(db, handle)?,
        })
    }

    /// The place this channel is counted from. The local one can be ahead of
    /// the shared one, so it goes with the ask.
    fn after(&self, c: &ChannelSummary) -> u64 {
        let local = match self.positions.get(&c.id) {
            Some(at) => *at,
            None if self.baseline => c.head,
            None => 0,
        };
        local.max(c.max_read.unwrap_or(0))
    }
}

/// Ask the server, on this connection, for the channels with a number past
/// what was read, in batches of `ID_PAGE`. No request when there is none. A
/// server from before replies counts nothing: its messages can't be opened
/// either.
pub(super) async fn ask(
    client: &mut Client<'_, Binding>,
    local: &Local,
    channels: &[ChannelSummary],
) -> Result<Counts> {
    let mut counts = Counts::new();
    if client.supports_changes() {
        let asked = channels.iter().map(|c| (c, local.after(c)));
        let asked = asked.filter(|(c, after)| c.head > (*after).max(c.floor));
        let asked: Vec<_> = asked.map(|(c, after)| (c.id, after)).collect();
        for part in asked.chunks(ID_PAGE as usize) {
            let found = client.unread_counts(part).await?;
            counts.extend(part.iter().map(|(id, _)| *id).zip(found));
        }
    }
    Ok(counts)
}
