//! Keep a managed session open by presenting fresh passes (`reauth`).
use crate::{count, now, pack, transport::Transport, Bytes, Client, Error, Result};
use spaces_core::{
    pass::{SignedEnvelope, SpacePass},
    wire::SpaceSigner,
};
use std::{future::Future, pin::Pin, time::Duration};

/// A fresh pass from the host, usually fetched from Plus.
pub type PassFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>>;

/// Supplies a new pass for the same Space, device and purpose. The host owns
/// any Plus credentials; the client only sees the opaque pass bytes.
pub trait PassProvider: Send {
    fn pass(&mut self) -> PassFuture;
}
impl<F: FnMut() -> PassFuture + Send> PassProvider for F {
    fn pass(&mut self) -> PassFuture {
        self()
    }
}

/// Renew once this share of the pass lifetime remains.
const REMAINING_PERCENT: u64 = 30;
/// The server closes a socket that stays quiet for 60 s; speak well before.
pub(crate) const KEEPALIVE_MS: u64 = 45_000;

pub(crate) struct Renewal {
    provider: Box<dyn PassProvider>,
    /// Unix milliseconds.
    due: u64,
    /// Unix milliseconds of the last request on this session.
    pub(crate) active: u64,
}
impl Renewal {
    pub(crate) fn new(provider: Box<dyn PassProvider>, pass: &[u8]) -> Result<Self> {
        Ok(Self {
            provider,
            due: due(pass)?,
            active: now()?,
        })
    }
}

/// What an idle session does next, and when (Unix milliseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wake {
    Renew(u64),
    KeepAlive(u64),
}

/// The next wake for an idle session: renew when due, but never stay quiet
/// past [`KEEPALIVE_MS`] since the last request.
pub(crate) fn next_wake(due: u64, active: u64) -> Wake {
    let quiet = active.saturating_add(KEEPALIVE_MS);
    if due <= quiet {
        Wake::Renew(due)
    } else {
        Wake::KeepAlive(quiet)
    }
}

/// When about 30% of the pass's lifetime remains, in Unix milliseconds. The
/// pass is read, not verified; the server verifies it.
pub(crate) fn due(pass: &[u8]) -> Result<u64> {
    let env = SignedEnvelope::decode(pass).map_err(|_| Error::Invalid)?;
    let p = SpacePass::decode(&env.record).map_err(|_| Error::Invalid)?;
    let lifetime = p.expires.checked_sub(p.issued_at).ok_or(Error::Invalid)?;
    Ok(p.expires - lifetime * REMAINING_PERCENT / 100)
}

/// `(expires, due)` in Unix milliseconds read from an unverified pass.
pub(crate) fn schedule(pass: &[u8]) -> Result<(u64, u64)> {
    let env = SignedEnvelope::decode(pass).map_err(|_| Error::Invalid)?;
    let p = SpacePass::decode(&env.record).map_err(|_| Error::Invalid)?;
    let lifetime = p.expires.checked_sub(p.issued_at).ok_or(Error::Invalid)?;
    Ok((p.expires, p.expires - lifetime * REMAINING_PERCENT / 100))
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Present a fresh pass on this managed session. Returns the new session
    /// end in Unix milliseconds: the earlier of the pass expiry and the lease.
    /// A refused pass closes the session.
    pub async fn reauth(&mut self, pass: Vec<u8>) -> Result<u64> {
        let next = self.renewal.as_ref().map(|_| due(&pass)).transpose()?;
        let shown = schedule(&pass).ok();
        let mut f = self
            .transport
            .exchange("reauth", pack(vec![(1, Bytes(pass))]), "ok")
            .await?;
        let end = count(&mut f, 1)?;
        f.finish().map_err(|_| Error::Invalid)?;
        self.pass_schedule = shown;
        if let Some(schedule) = shown {
            self.transport.renewed(schedule);
        }
        if let (Some(r), Some(next)) = (self.renewal.as_mut(), next) {
            r.due = next;
            r.active = now()?;
        }
        Ok(end)
    }

    /// When automatic renewal is next due (Unix milliseconds), if this session
    /// renews itself.
    pub fn renew_at(&self) -> Option<u64> {
        self.renewal.as_ref().map(|r| r.due)
    }

    /// Fetch a pass from the provider and renew if renewal is due. Every
    /// request through this client calls it first. Returns whether it renewed.
    pub async fn renew_if_due(&mut self) -> Result<bool> {
        let Some(r) = self.renewal.as_mut() else {
            return Ok(false);
        };
        if now()? < r.due {
            return Ok(false);
        }
        let pass = r.provider.pass().await?;
        self.reauth(pass).await?;
        Ok(true)
    }

    /// For an idle session: sleep until renewal is due and renew, or, if the
    /// server's idle cutoff comes first, send a small read to keep the socket
    /// open. Call it in a loop. Cancel only while it sleeps (for example in
    /// `select!` against host work).
    pub async fn renew_when_due(&mut self) -> Result<()> {
        let Some(r) = self.renewal.as_ref() else {
            return Ok(());
        };
        match next_wake(r.due, r.active) {
            Wake::Renew(at) => {
                tokio::time::sleep(Duration::from_millis(at.saturating_sub(now()?))).await;
                self.renew_if_due().await.map(|_| ())
            }
            Wake::KeepAlive(at) => {
                tokio::time::sleep(Duration::from_millis(at.saturating_sub(now()?))).await;
                self.ask("group.info", pack(vec![])).await.map(|_| ())
            }
        }
    }

    /// The transport for something the server must get only once: after any
    /// renewal that is due, and known to reach the server.
    pub(crate) async fn ready(&mut self) -> Result<&mut Transport> {
        self.renew_if_due().await?;
        self.prove().await?;
        if let Some(r) = self.renewal.as_mut() {
            r.active = now()?;
        }
        Ok(&mut self.transport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;

    /// A 120 s pass is due for renewal at about 84 s, after the server's 60 s
    /// idle cutoff; an idle session must speak before then.
    #[test]
    fn idle_session_speaks_before_the_server_cutoff() {
        let due = T0 + 120_000 - 120_000 * REMAINING_PERCENT / 100;
        assert_eq!(due, T0 + 84_000);
        let mut active = T0;
        let mut t = T0;
        // Walk fake time through two pass lifetimes of idling.
        while t < T0 + 240_000 {
            let wake = next_wake(due.max(t + 1), active);
            let at = match wake {
                Wake::Renew(at) | Wake::KeepAlive(at) => at,
            };
            assert!(at - active < 60_000, "quiet for {} ms", at - active);
            t = at;
            active = at;
        }
    }

    #[test]
    fn renewal_wins_when_it_comes_first() {
        assert_eq!(next_wake(T0 + 10_000, T0), Wake::Renew(T0 + 10_000));
        assert_eq!(
            next_wake(T0 + 84_000, T0),
            Wake::KeepAlive(T0 + KEEPALIVE_MS)
        );
    }
}
