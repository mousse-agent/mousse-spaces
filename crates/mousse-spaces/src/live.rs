//! Supervisor-controlled state a managed server re-reads while running:
//! the pinned issuer keys and the endpoint deny list.
use spaces_core::{
    pass::{IssuerKeys, MAX_LIFETIME_MS, MAX_SKEW_MS},
    wire, PublicKey,
};
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
};
use tokio::sync::watch;

/// Format name of an `ASSIGNMENTS` file.
pub const ASSIGNMENTS_FORMAT: &str = "mousse-spaces-assignments";
/// Format name of an `ISSUER_KEYS` file.
pub const ISSUER_KEYS_FORMAT: &str = "mousse-spaces-issuer-keys";

/// Write a supervisor file: a `FORMAT v1 COUNT` header, one entry per line,
/// then `end SHA256` over every byte before that line.
pub fn seal(format: &str, entries: &[String]) -> String {
    use sha2::Digest;
    let mut body = format!("{format} v1 {}\n", entries.len());
    for e in entries {
        body.push_str(e);
        body.push('\n');
    }
    let sum = hex::encode(sha2::Sha256::digest(body.as_bytes()));
    format!("{body}end {sum}\n")
}

/// The entries of a sealed supervisor file. A torn, padded or altered file
/// (wrong header, count or checksum) is refused as a whole.
pub(crate) fn unseal<'a>(text: &'a str, format: &str) -> Result<Vec<&'a str>, wire::Invalid> {
    use sha2::Digest;
    let t = text.strip_suffix('\n').ok_or(wire::Invalid)?;
    let cut = t.rfind('\n').ok_or(wire::Invalid)?;
    let (body, trailer) = (&text[..=cut], &t[cut + 1..]);
    let sum = hex::encode(sha2::Sha256::digest(body.as_bytes()));
    if trailer != format!("end {sum}") {
        return Err(wire::Invalid);
    }
    let mut lines = body.lines();
    let header = lines.next().ok_or(wire::Invalid)?;
    let entries: Vec<&str> = lines.collect();
    if header != format!("{format} v1 {}", entries.len())
        || entries.iter().any(|l| l.trim().is_empty())
    {
        return Err(wire::Invalid);
    }
    Ok(entries)
}

/// What a reloaded supervisor file remembers for the run: once a sealed
/// file was accepted, an unsealed one is refused (no downgrade).
#[derive(Debug, Default)]
pub(crate) struct FileState {
    sealed: AtomicBool,
    warned: AtomicBool,
    rejected: AtomicU64,
}
impl FileState {
    pub(crate) fn accepted(&self, sealed: bool) {
        if sealed {
            self.sealed.store(true, Ordering::SeqCst);
        }
    }
    pub(crate) fn rejected(&self) {
        self.rejected.fetch_add(1, Ordering::SeqCst);
    }
    pub(crate) fn rejections(&self) -> u64 {
        self.rejected.load(Ordering::SeqCst)
    }
}

/// The entry lines of a supervisor file of at most `cap` bytes, and whether
/// it was sealed. A file starting with `format` is verified strictly. Any
/// other file is read in the deprecated unsealed form (one entry per
/// non-empty line), unless a sealed file was accepted earlier in this run.
pub(crate) fn read_entries(
    path: &Path,
    cap: u64,
    format: &str,
    state: &FileState,
) -> Result<(Vec<String>, bool), wire::Invalid> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap + 1).read_to_string(&mut text))
        .map_err(|_| wire::Invalid)?;
    if text.len() as u64 > cap {
        return Err(wire::Invalid);
    }
    if text.starts_with(format) {
        let entries = unseal(&text, format)?;
        return Ok((entries.into_iter().map(str::to_owned).collect(), true));
    }
    if state.sealed.load(Ordering::SeqCst) {
        return Err(wire::Invalid);
    }
    if !state.warned.swap(true, Ordering::SeqCst) {
        eprintln!("{format}: unsealed file accepted; this form is deprecated and will be removed");
    }
    let entries = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    Ok((entries, false))
}

/// Pinned issuer keys, replaced as a whole when the file is rotated.
#[derive(Clone, Default)]
pub struct Issuers {
    keys: Arc<RwLock<IssuerKeys>>,
    file: Arc<FileState>,
}
impl From<IssuerKeys> for Issuers {
    fn from(keys: IssuerKeys) -> Self {
        Self {
            keys: Arc::new(RwLock::new(keys)),
            file: Arc::default(),
        }
    }
}
impl Issuers {
    pub fn current(&self) -> IssuerKeys {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn replace(&self, keys: IssuerKeys) {
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = keys;
    }
    pub fn is_empty(&self) -> bool {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }
    /// Load the issuer key file into these keys. A refused file leaves them
    /// unchanged and counts as a rejection.
    pub fn load_file(&self, path: &Path) -> Result<(), wire::Invalid> {
        let result = Self::parse_with(path, &self.file);
        match result {
            Ok((keys, sealed)) => {
                self.replace(keys);
                self.file.accepted(sealed);
                Ok(())
            }
            Err(e) => {
                self.file.rejected();
                Err(e)
            }
        }
    }
    /// How many reloads were refused so far.
    pub fn rejections(&self) -> u64 {
        self.file.rejections()
    }
    /// Parse an issuer key file (sealed, or the deprecated unsealed form):
    /// one SEC1 hex key per line, at least one, at most 64 KiB.
    pub fn parse_file(path: &Path) -> Result<IssuerKeys, wire::Invalid> {
        Ok(Self::parse_with(path, &FileState::default())?.0)
    }
    fn parse_with(path: &Path, state: &FileState) -> Result<(IssuerKeys, bool), wire::Invalid> {
        let (entries, sealed) = read_entries(path, 65_536, ISSUER_KEYS_FORMAT, state)?;
        let keys = entries
            .iter()
            .map(|l| l.trim())
            .map(|l| {
                let mut b = [0; 65];
                hex::decode_to_slice(l, &mut b).map_err(|_| wire::Invalid)?;
                PublicKey::from_sec1(&b).map_err(|_| wire::Invalid)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Err(wire::Invalid);
        }
        Ok((IssuerKeys::new(keys), sealed))
    }
}

/// Longest denial, in milliseconds (30 days).
pub const DENY_MAX_MS: u64 = 30 * 24 * 3600 * 1000;

#[derive(Debug, PartialEq, Eq)]
pub enum DenyError {
    /// `until` is not in the future or lies beyond `DENY_MAX_MS`.
    Invalid,
}

/// How long an endpoint's latest denial sequence is remembered: 660,000 ms.
/// A pass is valid for at most 630,000 ms after it is checked (a 600,000 ms
/// lifetime, `MAX_LIFETIME_MS`, plus 30,000 ms of future `issuedAt`,
/// `MAX_SKEW_MS`). A session renews within that and then records a newer
/// sequence, or ends, so no open session needs an older entry.
const HISTORY_MS: u64 = MAX_LIFETIME_MS + MAX_SKEW_MS + 30_000;
const _: () = assert!(HISTORY_MS == 660_000 && HISTORY_MS > MAX_LIFETIME_MS + MAX_SKEW_MS);

#[derive(Default)]
struct Inner {
    /// Live denials: endpoint to until (Unix ms).
    active: HashMap<[u8; 32], u64>,
    /// `active` ordered by when each ends, to drop only those that ended.
    ends: BTreeSet<(u64, [u8; 32])>,
    /// Sequence number and time (Unix ms) of each endpoint's latest
    /// denial, kept after undeny for `HISTORY_MS`.
    last: HashMap<[u8; 32], (u64, u64)>,
    /// `last` ordered by time, one entry per endpoint, to drop only those
    /// that are too old. A repeated denial replaces its endpoint's entry.
    made: BTreeSet<(u64, u64, [u8; 32])>,
    /// Highest sequence expired from `last`: older sessions close.
    floor: u64,
    seq: u64,
}
impl Inner {
    /// Drop denials that ended and history older than `HISTORY_MS`. Each
    /// entry is visited once when it goes, so a burst costs its own size.
    fn expire(&mut self, now: u64) {
        while let Some(&(until, endpoint)) = self.ends.first() {
            if until > now {
                break;
            }
            self.ends.pop_first();
            self.active.remove(&endpoint);
        }
        while let Some(&(at, seq, endpoint)) = self.made.first() {
            if now.saturating_sub(at) < HISTORY_MS {
                break;
            }
            self.made.pop_first();
            self.last.remove(&endpoint);
            self.floor = self.floor.max(seq);
        }
        // After a burst, give back what is no longer used.
        shrink_map(&mut self.active);
        shrink_map(&mut self.last);
    }
}

fn shrink_map<V>(map: &mut HashMap<[u8; 32], V>) {
    if map.capacity() > 4 * map.len() + 64 {
        map.shrink_to(2 * map.len());
    }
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
            // Memory follows time, not a count: a denial is gone once it
            // ends (at most 30 days on), and its history 660,000 ms on.
            g.expire(now);
            let before = g.active.get(&endpoint).copied();
            let until = before.map_or(until, |b| b.max(until));
            if let Some(b) = before {
                g.ends.remove(&(b, endpoint));
            }
            g.active.insert(endpoint, until);
            g.ends.insert((until, endpoint));
            g.seq += 1;
            let seq = g.seq;
            // The newer denial covers every session the older one did.
            if let Some((old, at)) = g.last.insert(endpoint, (seq, now)) {
                g.made.remove(&(at, old, endpoint));
            }
            g.made.insert((now, seq, endpoint));
            seq
        };
        self.changed.send_replace(seq);
        Ok(())
    }
    /// Lift a denial for new passes. Sessions admitted before it stay closed.
    pub fn undeny(&self, endpoint: &[u8; 32]) -> bool {
        let mut g = self.lock();
        let Some(until) = g.active.remove(endpoint) else {
            return false;
        };
        g.ends.remove(&(until, *endpoint));
        true
    }
    /// Whether new passes for `endpoint` are refused now. Every admission
    /// asks, so this also drops what has expired.
    pub fn denied(&self, endpoint: &[u8; 32], now: u64) -> bool {
        let mut g = self.lock();
        g.expire(now);
        g.active.get(endpoint).is_some_and(|u| *u > now)
    }
    /// The current denial sequence. Read it before admitting a session.
    pub fn seq(&self) -> u64 {
        self.lock().seq
    }
    /// Whether `endpoint` was denied after sequence `seen`.
    pub fn denied_since(&self, endpoint: &[u8; 32], seen: u64) -> bool {
        let g = self.lock();
        g.floor > seen || g.last.get(endpoint).is_some_and(|(s, _)| *s > seen)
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
    use std::time::Duration;

    #[test]
    fn sealed_files_refuse_torn_and_altered_copies() {
        let entries = vec!["a 1 17000000000".to_string(), "b 2 3".to_string()];
        let whole = seal(ASSIGNMENTS_FORMAT, &entries);
        assert_eq!(
            unseal(&whole, ASSIGNMENTS_FORMAT).unwrap(),
            ["a 1 17000000000", "b 2 3"]
        );
        // Every truncation is refused, including one inside a number.
        for n in 0..whole.len() - 1 {
            assert!(
                unseal(&whole[..n], ASSIGNMENTS_FORMAT).is_err(),
                "cut at {n}"
            );
        }
        assert!(unseal(&whole.replace("17000000000", "17"), ASSIGNMENTS_FORMAT).is_err());
        assert!(unseal(&whole, ISSUER_KEYS_FORMAT).is_err());
        assert!(unseal("", ASSIGNMENTS_FORMAT).is_err());
        assert!(unseal(&format!("{whole}x\n"), ASSIGNMENTS_FORMAT).is_err());
        // Zero entries is a valid, deliberate empty set.
        assert!(unseal(&seal(ASSIGNMENTS_FORMAT, &[]), ASSIGNMENTS_FORMAT)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_sealed_file_needs_its_final_newline() {
        let whole = seal(ASSIGNMENTS_FORMAT, &["a".to_string()]);
        assert!(unseal(&whole, ASSIGNMENTS_FORMAT).is_ok());
        assert!(unseal(whole.trim_end(), ASSIGNMENTS_FORMAT).is_err());
    }

    #[test]
    fn unsealed_files_are_read_until_a_sealed_one_was_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let state = FileState::default();
        // Legacy: one entry per non-empty line; empty means an empty set.
        std::fs::write(&path, "a\n\nb\n").unwrap();
        let (entries, sealed) = read_entries(&path, 1024, ASSIGNMENTS_FORMAT, &state).unwrap();
        assert_eq!(
            (entries, sealed),
            (vec!["a".to_string(), "b".to_string()], false)
        );
        std::fs::write(&path, "").unwrap();
        assert!(read_entries(&path, 1024, ASSIGNMENTS_FORMAT, &state)
            .unwrap()
            .0
            .is_empty());
        // A torn sealed file is never read as legacy.
        let whole = seal(ASSIGNMENTS_FORMAT, &["a".to_string()]);
        std::fs::write(&path, &whole[..whole.len() - 3]).unwrap();
        assert!(read_entries(&path, 1024, ASSIGNMENTS_FORMAT, &state).is_err());
        // After a sealed file is accepted, no downgrade.
        std::fs::write(&path, &whole).unwrap();
        let (_, sealed) = read_entries(&path, 1024, ASSIGNMENTS_FORMAT, &state).unwrap();
        assert!(sealed);
        state.accepted(sealed);
        std::fs::write(&path, "a\n").unwrap();
        assert!(read_entries(&path, 1024, ASSIGNMENTS_FORMAT, &state).is_err());
        std::fs::write(&path, "").unwrap();
        assert!(read_entries(&path, 1024, ASSIGNMENTS_FORMAT, &state).is_err());
    }

    #[test]
    fn a_file_over_the_cap_is_refused_even_with_a_valid_sealed_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let whole = seal(ASSIGNMENTS_FORMAT, &["a".to_string()]);
        let cap = whole.len() as u64;
        std::fs::write(&path, &whole).unwrap();
        assert!(read_entries(&path, cap, ASSIGNMENTS_FORMAT, &FileState::default()).is_ok());
        std::fs::write(&path, format!("{whole}trailing")).unwrap();
        assert!(read_entries(&path, cap, ASSIGNMENTS_FORMAT, &FileState::default()).is_err());
    }

    fn nth(i: u64) -> [u8; 32] {
        let mut e = [2; 32];
        e[..8].copy_from_slice(&i.to_be_bytes());
        e
    }

    #[test]
    fn active_denials_have_no_count_and_expire_on_check() {
        let d = Denials::default();
        assert_eq!(d.deny([1; 32], 100, 100), Err(DenyError::Invalid));
        assert_eq!(
            d.deny([1; 32], 101 + DENY_MAX_MS, 100),
            Err(DenyError::Invalid)
        );
        d.deny([1; 32], 200, 100).unwrap();
        assert!(d.denied(&[1; 32], 199));
        assert!(!d.denied(&[1; 32], 200));
        // Above the 4,096 a server once held: every one holds.
        for i in 0..5_000 {
            d.deny(nth(i), 1000, 100).unwrap();
        }
        assert_eq!(d.len(), 5_000);
        assert!((0..5_000).all(|i| d.denied(&nth(i), 999)));
        assert!(!d.denied(&[3; 32], 999));
        // A later deny extends, never shortens; undeny lifts it.
        d.deny(nth(0), 500, 200).unwrap();
        d.deny(nth(1), 5000, 200).unwrap();
        assert!(d.undeny(&nth(2)));
        assert!(!d.undeny(&nth(2)));
        assert!(!d.denied(&nth(2), 300));
        // Once they end, a check alone drops them and gives the room back.
        assert!(d.denied(&nth(1), 1000));
        assert_eq!(d.len(), 1);
        assert!(d.lock().active.capacity() < 1024);
        assert_eq!(d.lock().ends.len(), 1);
        assert!(d.undeny(&nth(1)));
        assert!(d.is_empty() && d.lock().ends.is_empty());
    }

    #[test]
    fn denial_history_has_no_count_and_expires_after_its_window() {
        let d = Denials::default();
        let before = d.seq();
        // Above the 16,384 entries of history a server once kept, each
        // denial short so that few are active at once.
        for i in 0..20_000u64 {
            d.deny(nth(i), 100 + i + 1, 100 + i).unwrap();
            assert!(d.len() <= 2);
        }
        let between = d.seq();
        let end = 100 + 19_999;
        assert_eq!(d.lock().last.len(), 20_000, "all within the window");
        assert!((0..20_000).all(|i| d.denied_since(&nth(i), before)));
        // A check alone forgets what is older than the window, and only that.
        assert!(!d.denied(&[1; 32], 100 + HISTORY_MS + 9_999));
        assert_eq!(d.lock().last.len(), 10_000);
        assert!(!d.denied(&[1; 32], end + HISTORY_MS));
        {
            let g = d.lock();
            assert!(g.last.is_empty() && g.made.is_empty());
            assert!(g.last.capacity() < 1024);
        }
        d.deny([1; 32], end + HISTORY_MS + 100, end + HISTORY_MS)
            .unwrap();
        let after = d.seq();
        // A session from before the forgotten ones still closes, as any
        // session admitted that long ago has renewed or ended.
        assert!(d.denied_since(&[7; 32], before));
        // One admitted after them is untouched by them,
        assert!(!d.denied_since(&[7; 32], between));
        // and still hears of later ones.
        assert!(d.denied_since(&[1; 32], between));
        assert!(!d.denied_since(&[1; 32], after));
    }

    #[test]
    fn a_repeated_denial_keeps_one_history_entry() {
        let d = Denials::default();
        let before = d.seq();
        for n in 0..10_000u64 {
            d.deny([1; 32], 200 + n, 100 + n).unwrap();
        }
        let between = d.seq();
        {
            let g = d.lock();
            assert_eq!((g.last.len(), g.made.len()), (1, 1));
        }
        // Sessions from before any of them still close.
        assert!(d.denied_since(&[1; 32], before));
        assert!(d.denied_since(&[1; 32], between - 1));
        assert!(!d.denied_since(&[1; 32], between));
        // Once the latest is older than the window, one step forgets it.
        assert!(!d.denied(&[2; 32], 100 + 9_999 + HISTORY_MS));
        let g = d.lock();
        assert!(g.last.is_empty() && g.made.is_empty());
        assert_eq!(g.floor, between);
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
