//! Tells the colocated supervisor which Spaces changed, right after commit.
//!
//! A listener is told a Space's ID, never what changed: it asks for the
//! state it needs. IDs waiting for a slow listener are merged, so nothing is
//! dropped and what waits is bounded by the number of Spaces. A listener that
//! was away asks about everything once when it is back.
use spaces_core::Id;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::Notify;

#[derive(Default)]
pub(crate) struct Listener {
    waiting: Mutex<BTreeSet<Id>>,
    wake: Notify,
}

impl Listener {
    /// The next Space that changed. Cancelling loses nothing.
    pub(crate) async fn next(&self) -> Id {
        loop {
            let first = self
                .waiting
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_first();
            match first {
                Some(space) => return space,
                None => self.wake.notified().await,
            }
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Hooks(Arc<Mutex<Vec<Weak<Listener>>>>);

impl Hooks {
    /// Hear of every change committed from now on, until dropped.
    pub(crate) fn listen(&self) -> Arc<Listener> {
        let listener = Arc::new(Listener::default());
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|l| l.strong_count() > 0);
        all.push(Arc::downgrade(&listener));
        listener
    }

    /// Call after the commit.
    pub(crate) fn changed(&self, space: Id) {
        for listener in self.0.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let Some(listener) = listener.upgrade() else {
                continue;
            };
            listener
                .waiting
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(space);
            listener.wake.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_slow_listener_misses_no_space_and_hears_repeats_once() {
        let hooks = Hooks::default();
        let (slow, gone) = (hooks.listen(), hooks.listen());
        drop(gone);
        for round in 0..3 {
            for n in 0..200u8 {
                hooks.changed([n; 16]);
            }
            let _ = round;
        }
        for n in 0..200u8 {
            assert_eq!(slow.next().await, [n; 16]);
        }
        let quiet = tokio::time::timeout(Duration::from_millis(50), slow.next()).await;
        assert!(quiet.is_err());
        // A change after it was read is told again.
        hooks.changed([7; 16]);
        assert_eq!(slow.next().await, [7; 16]);
    }
}
