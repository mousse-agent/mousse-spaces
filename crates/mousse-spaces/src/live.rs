//! Supervisor-controlled state a managed server re-reads while running:
//! the pinned issuer keys and the endpoint deny list.
use spaces_core::{pass::IssuerKeys, wire, PublicKey};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::sync::watch;

/// Pinned issuer keys, replaced as a whole when the file is rotated.
#[derive(Clone, Default)]
pub struct Issuers(Arc<RwLock<IssuerKeys>>);
impl From<IssuerKeys> for Issuers {
    fn from(keys: IssuerKeys) -> Self {
        Self(Arc::new(RwLock::new(keys)))
    }
}
impl Issuers {
    pub fn current(&self) -> IssuerKeys {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn replace(&self, keys: IssuerKeys) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = keys;
    }
    pub fn is_empty(&self) -> bool {
        self.0.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }
    /// One issuer public key per line (SEC1 hex), at least one, at most 64 KiB.
    pub fn parse_file(path: &Path) -> Result<IssuerKeys, wire::Invalid> {
        use std::io::Read;
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(65_537).read_to_string(&mut text))
            .map_err(|_| wire::Invalid)?;
        if text.len() > 65_536 {
            return Err(wire::Invalid);
        }
        let keys = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| {
                let mut b = [0; 65];
                hex::decode_to_slice(l, &mut b).map_err(|_| wire::Invalid)?;
                PublicKey::from_sec1(&b).map_err(|_| wire::Invalid)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Err(wire::Invalid);
        }
        Ok(IssuerKeys::new(keys))
    }
}

/// Re-read the issuer key file every `interval`. A file that fails to parse
/// keeps the last good keys and logs one line without its contents.
pub fn watch_issuers(
    live: Issuers,
    path: PathBuf,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failing = false;
        loop {
            tick.tick().await;
            let p = path.clone();
            match tokio::task::spawn_blocking(move || Issuers::parse_file(&p)).await {
                Ok(Ok(next)) => {
                    live.replace(next);
                    failing = false;
                }
                _ if !failing => {
                    failing = true;
                    eprintln!("issuer keys file unreadable; keeping the last good keys");
                }
                _ => {}
            }
        }
    })
}

/// Most endpoint references denied at once.
pub const DENY_MAX: usize = 4096;
/// Longest denial, in milliseconds (30 days).
pub const DENY_MAX_MS: u64 = 30 * 24 * 3600 * 1000;

#[derive(Debug, PartialEq, Eq)]
pub enum DenyError {
    /// `until` is not in the future or lies beyond `DENY_MAX_MS`.
    Invalid,
    /// `DENY_MAX` live entries already.
    Full,
}

/// Most endpoints whose latest denial sequence is remembered.
const HISTORY_MAX: usize = 4 * DENY_MAX;

#[derive(Default)]
struct Inner {
    /// Live denials: endpoint to until (Unix ms).
    active: HashMap<[u8; 32], u64>,
    /// Sequence number of each endpoint's latest denial, kept after undeny.
    last: HashMap<[u8; 32], u64>,
    /// Highest sequence evicted from `last`: older sessions close.
    floor: u64,
    seq: u64,
}

/// Endpoints whose passes are refused until a time. Every denial gets a
/// monotonic sequence number; a session records the number current when it
/// was admitted and closes once any later denial names its endpoint, even if
/// that denial has since been lifted.
#[derive(Clone)]
pub struct Denials {
    inner: Arc<Mutex<Inner>>,
    changed: Arc<watch::Sender<u64>>,
    /// Every managed send holds this for reading while it checks the
    /// denial sequence and writes; `deny` holds it for writing until its
    /// reply is sent, so no send authorized before a denial leaves after it.
    gate: Arc<tokio::sync::RwLock<()>>,
}
impl Default for Denials {
    fn default() -> Self {
        Self {
            inner: Arc::default(),
            changed: Arc::new(watch::channel(0).0),
            gate: Arc::default(),
        }
    }
}
impl Denials {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn deny(&self, endpoint: [u8; 32], until: u64, now: u64) -> Result<(), DenyError> {
        if until <= now || until - now > DENY_MAX_MS {
            return Err(DenyError::Invalid);
        }
        let seq = {
            let mut g = self.lock();
            g.active.retain(|_, u| *u > now);
            if !g.active.contains_key(&endpoint) && g.active.len() >= DENY_MAX {
                return Err(DenyError::Full);
            }
            let entry = g.active.entry(endpoint).or_insert(until);
            *entry = (*entry).max(until);
            g.seq += 1;
            let seq = g.seq;
            g.last.insert(endpoint, seq);
            if g.last.len() > HISTORY_MAX {
                if let Some((&e, &oldest)) = g.last.iter().min_by_key(|(_, s)| **s) {
                    g.last.remove(&e);
                    g.floor = g.floor.max(oldest);
                }
            }
            seq
        };
        self.changed.send_replace(seq);
        Ok(())
    }
    /// Lift a denial for new passes. Sessions admitted before it stay closed.
    pub fn undeny(&self, endpoint: &[u8; 32]) -> bool {
        self.lock().active.remove(endpoint).is_some()
    }
    /// Whether new passes for `endpoint` are refused now.
    pub fn denied(&self, endpoint: &[u8; 32], now: u64) -> bool {
        self.lock().active.get(endpoint).is_some_and(|u| *u > now)
    }
    /// The current denial sequence. Read it before admitting a session.
    pub fn seq(&self) -> u64 {
        self.lock().seq
    }
    /// Whether `endpoint` was denied after sequence `seen`.
    pub fn denied_since(&self, endpoint: &[u8; 32], seen: u64) -> bool {
        let g = self.lock();
        g.floor > seen || g.last.get(endpoint).is_some_and(|s| *s > seen)
    }
    pub fn len(&self) -> usize {
        self.lock().active.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Held by a send from its denial check until its bytes are written.
    pub(crate) async fn hold(&self) -> tokio::sync::OwnedRwLockReadGuard<()> {
        self.gate.clone().read_owned().await
    }
    /// Held by `deny` until its reply is sent: waits for in-flight sends.
    pub(crate) async fn barrier(&self) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        self.gate.clone().write_owned().await
    }
    /// Resolve once `endpoint` is denied after sequence `seen`.
    pub(crate) async fn wait(&self, endpoint: [u8; 32], seen: u64) {
        let mut rx = self.changed.subscribe();
        loop {
            if self.denied_since(&endpoint, seen) {
                return;
            }
            if rx.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denials_expire_and_are_bounded() {
        let d = Denials::default();
        assert_eq!(d.deny([1; 32], 100, 100), Err(DenyError::Invalid));
        assert_eq!(
            d.deny([1; 32], 101 + DENY_MAX_MS, 100),
            Err(DenyError::Invalid)
        );
        d.deny([1; 32], 200, 100).unwrap();
        assert!(d.denied(&[1; 32], 199));
        assert!(!d.denied(&[1; 32], 200));
        for i in 0..DENY_MAX - 1 {
            let mut e = [2; 32];
            e[..8].copy_from_slice(&(i as u64).to_be_bytes());
            d.deny(e, 1000, 100).unwrap();
        }
        assert_eq!(d.deny([3; 32], 1000, 100), Err(DenyError::Full));
        // An expired entry makes room; undeny frees one too.
        d.deny([3; 32], 1000, 300).unwrap();
        assert_eq!(d.len(), DENY_MAX);
        assert!(d.undeny(&[3; 32]));
        d.deny([4; 32], 1000, 300).unwrap();
        assert!(!d.undeny(&[9; 32]));
    }

    #[test]
    fn a_lifted_denial_still_closes_older_sessions() {
        let d = Denials::default();
        let before = d.seq();
        d.deny([1; 32], 900, 100).unwrap();
        assert!(d.undeny(&[1; 32]));
        assert!(!d.denied(&[1; 32], 100));
        assert!(d.denied_since(&[1; 32], before));
        assert!(!d.denied_since(&[2; 32], before));
        assert!(!d.denied_since(&[1; 32], d.seq()));
    }

    #[tokio::test]
    async fn a_session_wakes_for_a_denial_lifted_before_it_ran() {
        let d = Denials::default();
        let seen = d.seq();
        d.deny([1; 32], u64::MAX - 1, u64::MAX - 2).unwrap();
        d.undeny(&[1; 32]);
        let woke = tokio::time::timeout(Duration::from_millis(200), d.wait([1; 32], seen));
        assert!(woke.await.is_ok());
    }

    #[test]
    fn expired_denials_are_purged_on_insert() {
        let d = Denials::default();
        d.deny([1; 32], 200, 100).unwrap();
        d.deny([2; 32], 900, 300).unwrap();
        assert_eq!(d.len(), 1);
    }
}
