//! Tells the colocated supervisor which Spaces changed, right after commit.
//!
//! A listener is told a Space's ID, never what changed: it asks for the
//! state it needs. IDs waiting for a slow listener are merged, so nothing is
//! dropped and what waits is bounded by the number of Spaces. A listener that
//! was away asks about everything once when it is back.
use spaces_core::Id;
use std::{
    collections::{BTreeMap, BTreeSet},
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
pub(crate) struct Hooks(Arc<Mutex<Vec<Weak<Listener>>>>, Arc<Mutex<Owed>>);

/// Questions of the supervisor that got no answer. It never asks again by
/// itself: it is told `changed` when an answer is possible.
#[derive(Default)]
struct Owed {
    /// Could not be read, by Space: what was asked. Settled by the next
    /// request that reads the Space's file. Nothing here tries the file.
    unread: BTreeMap<Id, BTreeSet<String>>,
    /// Waiting for the engine, so that one wait is enough for a Space.
    busy: BTreeSet<Id>,
    /// Told once that an answer got lost, and none arrived since.
    lost: BTreeSet<Id>,
}

impl Hooks {
    /// Hear of every change committed from now on, until dropped.
    pub(crate) fn listen(&self) -> Arc<Listener> {
        let listener = Arc::new(Listener::default());
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|l| l.strong_count() > 0);
        all.push(Arc::downgrade(&listener));
        listener
    }

    fn owed(&self) -> std::sync::MutexGuard<'_, Owed> {
        self.1.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The Space's file could not be read for this question.
    pub(crate) fn unread(&self, space: Id, question: &str) {
        let question = question.to_owned();
        self.owed()
            .unread
            .entry(space)
            .or_default()
            .insert(question);
    }

    /// The Space's file was read. `answers` is the supervisor's question that
    /// this was for: it has that answer, and is told only of the others.
    pub(crate) fn read(&self, space: Id, answers: Option<&str>) {
        let mut owed = self.owed();
        let Some(questions) = owed.unread.get_mut(&space) else {
            return;
        };
        if let Some(question) = answers {
            questions.remove(question);
        }
        let others = !questions.is_empty();
        owed.unread.remove(&space);
        drop(owed);
        if others {
            self.changed(space);
        }
    }

    /// True for the first to wait for the engine on behalf of the Space, who
    /// calls `free` when it has it.
    pub(crate) fn busy(&self, space: Id) -> bool {
        self.owed().busy.insert(space)
    }

    pub(crate) fn free(&self, space: Id) {
        self.owed().busy.remove(&space);
        self.changed(space);
    }

    /// An answer about the Space did or did not reach the supervisor. A lost
    /// one is told once: when every answer is late, asking for another would
    /// never end.
    pub(crate) fn answered(&self, space: Id, arrived: bool) {
        let first = {
            let mut owed = self.owed();
            if arrived {
                owed.lost.remove(&space);
                false
            } else {
                owed.lost.insert(space)
            }
        };
        if first {
            self.changed(space);
        }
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

    async fn told(l: &Listener) -> bool {
        let wait = Duration::from_millis(50);
        tokio::time::timeout(wait, l.next()).await.is_ok()
    }

    #[tokio::test]
    async fn a_file_that_could_not_be_read_is_told_of_once_it_was() {
        let hooks = Hooks::default();
        let l = hooks.listen();
        let (a, b) = ([1; 16], [2; 16]);
        hooks.unread(a, "roster");
        hooks.unread(a, "roster");
        assert!(!told(&l).await);
        // Another Space's file says nothing about this one.
        hooks.read(b, None);
        assert!(!told(&l).await);
        hooks.read(a, None);
        assert!(told(&l).await);
        hooks.read(a, None);
        assert!(!told(&l).await);
        // Asked again, and answered: nothing is left to tell.
        hooks.unread(a, "roster");
        hooks.read(a, Some("roster"));
        assert!(!told(&l).await);
        // An answer to one question leaves the other.
        hooks.unread(a, "roster");
        hooks.unread(a, "inspect");
        hooks.read(a, Some("inspect"));
        assert!(told(&l).await);
    }

    #[tokio::test]
    async fn answers_that_never_arrive_are_told_of_once() {
        let hooks = Hooks::default();
        let l = hooks.listen();
        let a = [1; 16];
        hooks.answered(a, true);
        assert!(!told(&l).await);
        hooks.answered(a, false);
        assert!(told(&l).await);
        for _ in 0..3 {
            hooks.answered(a, false);
        }
        assert!(!told(&l).await);
        hooks.answered(a, true);
        hooks.answered(a, false);
        assert!(told(&l).await);
    }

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
