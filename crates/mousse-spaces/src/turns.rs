//! Who may use the store now, and what still uses it.
//!
//! Requests for one Group take turns, in the order they came. Those for
//! different Groups don't wait for each other. A turn is waited for before a
//! blocking thread is taken, so a Group that takes long occupies one of them
//! however many wait for it.
//!
//! Locks are always taken in this order: a Group's fence, the turn of a
//! creation, the turn of a Group, and then the store's own locks. Nothing
//! waits for a second Group while it has a turn.
use spaces_core::Id;
use std::{
    collections::{BTreeSet, HashMap},
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard, Weak},
};
use tokio::sync::{Notify, OwnedMutexGuard};

/// One `V` for each key. An entry lives only while somebody holds its value,
/// so the map is bounded by open connections.
pub(crate) struct Keyed<K, V>(pub(crate) Arc<Mutex<HashMap<K, Weak<V>>>>);

impl<K, V> Clone for Keyed<K, V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<K, V> Default for Keyed<K, V> {
    fn default() -> Self {
        Self(Default::default())
    }
}
impl<K: Eq + Hash, V: Default> Keyed<K, V> {
    pub(crate) fn get(&self, key: K) -> Arc<V> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = map.get(&key).and_then(Weak::upgrade) {
            return live;
        }
        map.retain(|_, w| w.strong_count() > 0);
        let value = Arc::default();
        map.insert(key, Arc::downgrade(&value));
        value
    }
}

/// Held for as long as a request uses its Group.
pub(crate) type Turn = OwnedMutexGuard<()>;

#[derive(Clone, Default)]
pub(crate) struct Turns {
    groups: Keyed<Id, tokio::sync::Mutex<()>>,
    /// By operation ID: a Group that is being created has no known ID yet.
    creations: Keyed<Id, tokio::sync::Mutex<()>>,
}
impl Turns {
    pub(crate) async fn group(&self, group: Id) -> Turn {
        self.groups.get(group).lock_owned().await
    }
    pub(crate) async fn creation(&self, op: Id) -> Turn {
        self.creations.get(op).lock_owned().await
    }
    /// How many have or wait for the turn of `group`.
    #[cfg(test)]
    pub(crate) fn queued(&self, group: Id) -> usize {
        let map = self.groups.0.lock().unwrap();
        map.get(&group).map_or(0, Weak::strong_count)
    }
}

/// What runs on blocking threads. It goes on when the connection that asked
/// for it is gone.
#[derive(Clone, Default)]
pub(crate) struct Work {
    /// The next number, and those of what still runs.
    running: Arc<Mutex<(u64, BTreeSet<u64>)>>,
    ended: Arc<Notify>,
}
pub(crate) struct Running(Work, u64);

impl Work {
    fn lock(&self) -> MutexGuard<'_, (u64, BTreeSet<u64>)> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub(crate) fn start(&self) -> Running {
        let mut running = self.lock();
        let number = running.0;
        running.0 += 1;
        running.1.insert(number);
        drop(running);
        Running(self.clone(), number)
    }
    /// Wait for all that runs now. What starts later is not waited for, and
    /// is not held up either.
    pub(crate) async fn finished(&self) {
        let next = self.lock().0;
        loop {
            let ended = self.ended.notified();
            tokio::pin!(ended);
            // Listening before the look, so that no end is missed.
            ended.as_mut().enable();
            if self.lock().1.first().is_none_or(|oldest| *oldest >= next) {
                return;
            }
            ended.await;
        }
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.0.lock().1.remove(&self.1);
        self.0.ended.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::Future, pin::pin, task::Poll};

    /// Whether `f` is done without waiting for anything.
    async fn ready(f: impl Future) -> bool {
        let mut f = pin!(f);
        std::future::poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx).is_ready())).await
    }

    #[tokio::test]
    async fn a_group_takes_turns_in_order_and_holds_up_no_other() {
        let turns = Turns::default();
        let (a, b) = ([1; 16], [2; 16]);
        let first = turns.group(a).await;
        let (mut second, mut third) = (pin!(turns.group(a)), pin!(turns.group(a)));
        assert!(!ready(second.as_mut()).await);
        assert!(!ready(third.as_mut()).await);
        assert!(ready(turns.group(b)).await);
        // An operation ID is not a Group's.
        assert!(ready(turns.creation(a)).await);
        drop(first);
        assert!(!ready(third.as_mut()).await, "the second came before it");
        let second = second.await;
        assert!(!ready(third.as_mut()).await);
        drop(second);
        drop(third.await);
        // Nothing is kept of a Group that nobody uses.
        drop(turns.group(b).await);
        assert_eq!(turns.groups.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn only_what_runs_already_is_waited_for() {
        let work = Work::default();
        assert!(ready(work.finished()).await);
        let (one, two) = (work.start(), work.start());
        let mut finished = pin!(work.finished());
        assert!(!ready(finished.as_mut()).await);
        let _later = work.start();
        drop(two);
        assert!(!ready(finished.as_mut()).await);
        drop(one);
        assert!(ready(finished.as_mut()).await);
        assert!(!ready(work.finished()).await);
    }
}
