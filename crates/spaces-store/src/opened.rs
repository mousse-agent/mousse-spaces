//! Databases that live delivery and the pages of a list keep open between reads.
//!
//! Opening a Group's file checks all of it, which takes longer the more it
//! holds. Every live device polls after every change, so they share one opened
//! file. Each poll still reads membership and channel access in its own
//! transaction. Any other request for the Group closes the file first, so it
//! is checked again and never stays open while the file is removed.
use crate::{Connection, Id};
use std::{cell::RefCell, collections::HashMap};

/// Files kept at once. Past this a poll opens its Group's file for itself.
const KEPT: usize = 64;

#[derive(Default)]
pub(crate) struct Opened(RefCell<HashMap<Id, Connection>>);

impl Opened {
    pub(crate) fn take(&self, group: Id) -> Option<Connection> {
        self.0.borrow_mut().remove(&group)
    }
    /// Keep a file whose last use succeeded.
    pub(crate) fn keep(&self, group: Id, db: Connection) {
        let mut kept = self.0.borrow_mut();
        if kept.len() < KEPT {
            kept.insert(group, db);
        }
    }
    pub(crate) fn close(&self, group: Option<Id>) {
        match group {
            Some(group) => drop(self.take(group)),
            None => self.0.borrow_mut().clear(),
        }
    }
}
