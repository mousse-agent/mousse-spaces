//! A channel's history read newest first, page by page, down to its
//! retention floor. No page count stops a read early: a long history is
//! read to its end, one page in memory at a time.
use crate::{profile::Binding, Failure, Result};
use spaces_client::{Client, History, Row};
use spaces_core::Id;

const CANNOT_CHECK: Failure = Failure("cannot_check");

/// One page of a channel's history before `before` (a live client, or a
/// test's fake).
pub(crate) trait Pages {
    async fn page(&mut self, channel: Id, before: Option<u64>) -> Result<History>;
}

impl Pages for Client<'_, Binding> {
    async fn page(&mut self, channel: Id, before: Option<u64>) -> Result<History> {
        Ok(self.history(channel, before).await?)
    }
}

/// A read of one channel back to its floor. Each page must end older than
/// the one before, so the read always ends; a page that does not is
/// `cannot_check`, never a shorter history.
pub(crate) struct Back {
    channel: Id,
    before: Option<u64>,
    done: bool,
}

impl Back {
    pub(crate) fn new(channel: Id) -> Self {
        Self {
            channel,
            before: None,
            done: false,
        }
    }

    /// A read that goes on from `before`, as an earlier one left it.
    pub(crate) fn from(channel: Id, before: u64) -> Self {
        Self {
            channel,
            before: Some(before),
            done: false,
        }
    }

    /// The next older page, or `None` once the floor was read.
    pub(crate) async fn next<P: Pages>(&mut self, p: &mut P) -> Result<Option<History>> {
        if self.done {
            return Ok(None);
        }
        let page = p.page(self.channel, self.before).await?;
        match page.older() {
            Some(seq) if self.before.is_none_or(|b| seq < b) => self.before = Some(seq),
            Some(_) => return Err(CANNOT_CHECK),
            None => self.done = true,
        }
        Ok(Some(page))
    }
}

/// The newest row of `channel` that `want` picks, read back to the floor.
pub(crate) async fn find_back<P: Pages, T>(
    p: &mut P,
    channel: Id,
    mut want: impl FnMut(&Row) -> Option<T>,
) -> Result<Option<T>> {
    let mut back = Back::new(channel);
    while let Some(page) = back.next(p).await? {
        if let Some(found) = page.rows.iter().find_map(&mut want) {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use spaces_core::wire::Message;

    /// The id of the message at `seq`.
    pub(crate) fn id(seq: u64) -> Id {
        let mut id = [0; 16];
        id[8..].copy_from_slice(&seq.to_be_bytes());
        id
    }

    /// A channel of `head` messages, sequences up to `floor` purged, served
    /// twelve a page as the server does. `fail_at` loses one answer.
    pub(crate) struct Channel {
        pub head: u64,
        pub floor: u64,
        pub fail_at: Option<usize>,
        pub stale: bool,
        pub pages: usize,
        /// Text of chosen messages; the rest say `message <seq>`.
        pub texts: std::collections::HashMap<u64, String>,
    }

    impl Channel {
        pub(crate) fn new(head: u64) -> Self {
            Self {
                head,
                floor: 0,
                fail_at: None,
                stale: false,
                pages: 0,
                texts: std::collections::HashMap::new(),
            }
        }
    }

    impl Pages for Channel {
        async fn page(&mut self, channel: Id, before: Option<u64>) -> Result<History> {
            self.pages += 1;
            if self.fail_at == Some(self.pages) {
                self.fail_at = None;
                return Err(Failure("unavailable"));
            }
            // A stale answer repeats the newest page whatever was asked.
            let before = if self.stale { None } else { before };
            let top = self.head.min(before.unwrap_or(u64::MAX).saturating_sub(1));
            let low = top.saturating_sub(12).max(self.floor);
            let key = mousse_net_core::identity::SoftwareKey::from_secret_bytes(&[5; 32]).unwrap();
            let rows = (low + 1..=top)
                .rev()
                .map(|seq| Row {
                    message: Message {
                        group: [1; 16],
                        channel,
                        id: id(seq),
                        member: [2; 16],
                        author: key.public_key(),
                        created: seq,
                        text: self
                            .texts
                            .get(&seq)
                            .cloned()
                            .unwrap_or_else(|| format!("message {seq}")),
                    },
                    meta: None,
                    extension: None,
                    files: None,
                    body: None,
                    seq,
                    committed: seq,
                })
                .collect();
            Ok(History {
                rows,
                head: self.head,
                floor: self.floor,
            })
        }
    }

    fn found(c: &mut Channel, seq: u64) -> Result<Option<u64>> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(find_back(c, [3; 16], |r| {
                (r.message.id == id(seq)).then_some(r.seq)
            }))
    }

    #[test]
    fn a_message_far_past_the_old_page_counts_is_found() {
        // The old scans stopped after 4 and 20 pages (48 and 240 messages).
        let mut c = Channel::new(2_000);
        assert_eq!(found(&mut c, 1_500), Ok(Some(1_500)));
        assert_eq!(found(&mut c, 1), Ok(Some(1)));
        // Every page read once, newest first, ending at the first message.
        c.pages = 0;
        assert_eq!(found(&mut c, 9_999), Ok(None));
        assert_eq!(c.pages, 2_000usize.div_ceil(12));
    }

    #[test]
    fn a_read_stops_at_the_retention_floor() {
        let mut c = Channel {
            floor: 900,
            ..Channel::new(1_000)
        };
        assert_eq!(found(&mut c, 901), Ok(Some(901)));
        c.pages = 0;
        assert_eq!(found(&mut c, 900), Ok(None));
        assert_eq!(c.pages, 100usize.div_ceil(12));
        // An empty channel reads one page.
        let mut empty = Channel::new(0);
        assert_eq!(found(&mut empty, 1), Ok(None));
        assert_eq!(empty.pages, 1);
    }

    #[test]
    fn a_lost_answer_fails_the_read_and_a_new_read_starts_over() {
        let mut c = Channel {
            fail_at: Some(30),
            ..Channel::new(1_000)
        };
        assert_eq!(found(&mut c, 500), Err(Failure("unavailable")));
        c.pages = 0;
        assert_eq!(found(&mut c, 500), Ok(Some(500)));
    }

    #[test]
    fn a_page_that_is_not_older_is_cannot_check_not_a_loop() {
        let mut c = Channel {
            stale: true,
            ..Channel::new(1_000)
        };
        assert_eq!(found(&mut c, 500), Err(CANNOT_CHECK));
        assert_eq!(c.pages, 2);
    }
}
