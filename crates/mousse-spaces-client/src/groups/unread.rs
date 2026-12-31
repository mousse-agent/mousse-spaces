//! Unread counts from a server that leaves out the member's own messages from
//! every one of its devices (`channel.unread`). Without that server, or when
//! it refuses, `summary` takes this device's own sends off instead.
use super::{awaiting_baseline, Binding, Login};
use crate::{Result, DENIED};
use rusqlite::Connection;
use spaces_client::{ChannelSummary, Client, Error};
use spaces_core::{wire::directory::ID_PAGE, Id};
use std::collections::HashMap;

/// The server's counts, by channel.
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

    /// The position `summary` will count this channel from, before the floor:
    /// the local one can be ahead of the shared one, so it goes with the ask.
    fn after(&self, c: &ChannelSummary) -> u64 {
        let local = match self.positions.get(&c.id) {
            Some(at) => *at,
            None if self.baseline => c.head,
            None => 0,
        };
        local.max(c.max_read.unwrap_or(0))
    }
}

/// Ask the server, on this connection, for the channels that look unread, in
/// batches of `ID_PAGE`. No request when nothing does. A channel left out of
/// the result keeps this device's own count. `DENIED` when this device has
/// lost the Group in the meantime: the caller treats it as a refused
/// directory read.
pub(super) async fn ask(
    client: &mut Client<'_, Binding>,
    entry: &Binding,
    local: Option<&Local>,
    channels: &[ChannelSummary],
) -> Result<Counts> {
    ask_in(client, entry, local, channels, ID_PAGE as usize).await
}

/// `ask` with batches of `batch` channels.
pub(super) async fn ask_in(
    client: &mut Client<'_, Binding>,
    entry: &Binding,
    local: Option<&Local>,
    channels: &[ChannelSummary],
    batch: usize,
) -> Result<Counts> {
    let mut counts = Counts::new();
    let Some(local) = local.filter(|_| client.counts_unread()) else {
        return Ok(counts);
    };
    let asked: Vec<(Id, u64)> = channels
        .iter()
        .map(|c| (c, local.after(c)))
        .filter(|(c, after)| c.head > (*after).max(c.floor))
        .map(|(c, after)| (c.id, after))
        .collect();
    for part in asked.chunks(batch) {
        match client.unread_counts(part).await {
            Ok(found) => {
                let found = found.into_iter().map(|(main, _)| main);
                counts.extend(part.iter().map(|(id, _)| *id).zip(found));
            }
            // The server refuses every error's session, so no batch follows.
            Err(error) => {
                if needs_check(&error) {
                    still_member(entry).await?;
                }
                break;
            }
        }
    }
    Ok(counts)
}

/// Whether a failed count could mean that access ended. A refusal does, and
/// so does a lost connection: an older server also closes the socket on a
/// request kind it does not know. A server that cannot count, or a fault of
/// its own, says nothing about access.
fn needs_check(error: &Error) -> bool {
    matches!(error, Error::Denied | Error::Transport)
}

/// Ask once more, on a fresh connection and with a request every server
/// knows, whether this device can still read the Group. `DENIED` only on a
/// refusal; when it cannot tell, the directory already read stands.
async fn still_member(entry: &Binding) -> Result<()> {
    let mut client = match super::sign_in(entry).await {
        Ok(Login::Open(Ok(client))) => client,
        Ok(Login::Open(Err(Error::Denied)) | Login::Refused) => return Err(DENIED),
        Err(error) if error == DENIED => return Err(DENIED),
        _ => return Ok(()),
    };
    match client.group_info().await {
        Err(Error::Denied) => Err(DENIED),
        _ => Ok(()),
    }
}
