//! `owner.*` frames: this member's own sealed stream (permissions plan,
//! stages 6–9), in the encoding of `spaces_core::wire::owner`. Draft.
//!
//! The server holds ciphertext only. These calls move frames and check
//! what can be checked without opening anything: every page links to the
//! head this device already holds (`wire::owner::verify_page`), and an
//! effect entry carries a receipt. Opening, the author's signature and the
//! keeper's signature are the caller's (they need the device's seal key
//! and the keeper's key). Also `private.devices` for this member's own
//! enrolled seal keys, each with its enrollment proof checked.
use crate::{Client, Error, Result};
use mousse_net_core::identity::SoftwareKey;
use spaces_core::wire::{
    approvals::{LookupPublication, Publication, Published, Sent},
    owner::{
        verify_page, Append, Appended, Current, Entry, Found, Head, Load, Lookup, Page, GENESIS,
    },
    pack,
    private::{enrolled_member, DeviceKey, DeviceKeys, Devices},
    Fields, Hash, SpaceSigner,
};
use spaces_core::Id;

/// Whether an `owner.append` frame with `body` fits [`wire::SEND`], the
/// bound a server reads every frame at (counting a Group, as a Group
/// session sends one). A format bound, not a count: the entry has to fit.
fn append_fits(body: &[u8]) -> bool {
    let frame = spaces_core::wire::Frame {
        kind: "owner.append".into(),
        id: [0; 16],
        group: Some([0; 16]),
        body: body.to_vec(),
    };
    frame.encode().len() <= spaces_core::wire::SEND
}

/// One owner stream read page by page from the empty head, each page
/// checked to follow on from the one before. Nothing is kept between
/// pages: each page's entries go to the caller as they are checked, and
/// the head comes only with the last page, once the whole stream followed
/// on. Every page that says more follow must hold an entry, so the read
/// always moves on and ends.
pub struct OwnerPages {
    group: Id,
    member: Id,
    stream: Id,
    at: (u64, Hash),
}

impl OwnerPages {
    pub fn new(group: Id, member: Id, stream: Id) -> Self {
        Self {
            group,
            member,
            stream,
            at: (0, GENESIS),
        }
    }

    /// The position the next page is loaded after.
    pub fn after(&self) -> u64 {
        self.at.0
    }

    /// Check the next page: its entries, and the head once it was the last.
    pub fn push(&mut self, page: Page) -> Result<(Vec<Entry>, Option<Head>)> {
        self.at = verify_page(self.group, self.member, self.stream, self.at, &page)?;
        if page.more && page.entries.is_empty() {
            return Err(Error::Invalid);
        }
        let head = (!page.more).then_some(Head {
            seq: self.at.0,
            head: self.at.1,
        });
        Ok((page.entries, head))
    }
}

/// The reply's fields again as bytes, for decoders that take bytes. Only
/// keys up to `max` are taken; any other key makes it invalid.
fn raw(mut f: Fields, max: u64) -> Result<Vec<u8>> {
    let mut items = Vec::new();
    for k in 1..=max {
        if let Some(v) = f.optional(k) {
            items.push((k, v));
        }
    }
    f.finish()?;
    Ok(pack(items))
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether this session's server offered the owner stream: it echoed
    /// `owner-stream-v0` together with `private-v0`.
    /// The server key this session pinned and verified at login.
    pub fn server_key(&self) -> spaces_core::PublicKey {
        self.server
    }

    pub fn supports_owner_stream(&self) -> bool {
        self.transport.server_owner_stream
    }

    /// `owner.load`: one page after `after`.
    pub async fn owner_load(&mut self, stream: Id, after: u64) -> Result<Page> {
        let body = Load {
            owner: self.member,
            stream,
            after,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("owner.load", body, "ok")
            .await?;
        Ok(Page::decode(&raw(f, 4)?)?)
    }

    /// The next page of the stream `pages` reads, checked (`OwnerPages`).
    pub async fn owner_page(
        &mut self,
        pages: &mut OwnerPages,
    ) -> Result<(Vec<Entry>, Option<Head>)> {
        let page = self.owner_load(pages.stream, pages.after()).await?;
        pages.push(page)
    }

    /// `owner.append`: add after `expected`. An effect entry comes back
    /// recorded only with a receipt, which the caller must verify.
    /// An entry past one `send` frame is refused here, `limit`: a server
    /// closes the socket on it before reading it, and nothing is sent.
    pub async fn owner_append(&mut self, append: &Append) -> Result<Appended> {
        let body = append.encode();
        if !append_fits(&body) {
            return Err(Error::Limit);
        }
        let f = self
            .ready()
            .await?
            .exchange("owner.append", body, "ok")
            .await?;
        let out = Appended::decode(&raw(f, 5)?)?;
        if let Appended::Recorded { receipt, .. } = &out {
            if append.effect != receipt.is_some() {
                return Err(Error::Invalid);
            }
        }
        Ok(out)
    }

    /// `owner.current`: the head of one stream.
    pub async fn owner_current(&mut self, stream: Id) -> Result<Head> {
        let body = Current {
            owner: self.member,
            stream,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("owner.current", body, "ok")
            .await?;
        Ok(Head::decode(&raw(f, 2)?)?)
    }

    /// `owner.lookup`: what is recorded under `intent`, after a lost answer.
    pub async fn owner_lookup(&mut self, intent: &Hash) -> Result<Option<Found>> {
        let body = Lookup {
            owner: self.member,
            intent: *intent,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("owner.lookup", body, "ok")
            .await?;
        Ok(Found::decode(&raw(f, 6)?)?)
    }

    /// This member's own enrolled devices and seal keys, read for `place`
    /// (a channel this member reads). Each proof must be that device's
    /// signature binding that seal key to this member in this Group.
    pub async fn own_seal_devices(&mut self, place: Id) -> Result<Vec<DeviceKey>> {
        let body = Devices {
            members: vec![self.member],
            place,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("private.devices", body, "ok")
            .await?;
        let listed = DeviceKeys::decode(f)?;
        let mut out = Vec::with_capacity(listed.devices.len());
        for d in listed.devices {
            if d.member != self.member
                || enrolled_member(&d.proof, self.group, d.device, d.seal)? != self.member
            {
                return Err(Error::Invalid);
            }
            out.push(d);
        }
        Ok(out)
    }
}

/// Seal and sign one allowed reply as a bot, for `approval.publish`: the
/// text under the conversation's epoch key, the message under the bot's
/// key (`bot_key`), the bot's owner as its member.
#[allow(clippy::too_many_arguments)]
pub fn approval_message(
    bot_key: &SoftwareKey,
    group: Id,
    owner: Id,
    key: &spaces_seal::ConversationKey,
    conversation: Id,
    epoch: u64,
    id: Id,
    created: u64,
    text: &str,
) -> Result<Vec<u8>> {
    use data_encoding::BASE64;
    let body = crate::private::payload(text, Vec::new())?;
    let sealed = spaces_seal::encrypt(key, group, conversation, id, epoch, &body)
        .map_err(|_| Error::Invalid)?;
    let message = spaces_core::wire::Message {
        group,
        member: owner,
        author: bot_key.public_key(),
        id,
        channel: conversation,
        text: BASE64.encode(&sealed),
        created,
    };
    Ok(message.signed(bot_key)?)
}

/// `approval.publish` over a bot's transport: only that bot's own
/// publication. `BotClient::approval_publish` calls this.
pub(crate) async fn approval_publish(
    transport: &mut crate::transport::Transport,
    bot: Id,
    owner: Id,
    p: &Publication,
) -> Result<Published> {
    if p.bot != bot || p.owner != owner {
        return Err(Error::Denied);
    }
    let f = transport
        .exchange("approval.publish", p.encode(), "ok")
        .await?;
    Ok(Published::decode(&raw(f, 3)?)?)
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// `approval.lookup`: whether this member's publication `id` went out.
    pub async fn approval_lookup(&mut self, id: Id) -> Result<Option<Sent>> {
        let body = LookupPublication {
            id,
            owner: self.member,
        }
        .encode();
        let f = self
            .ready()
            .await?
            .exchange("approval.lookup", body, "ok")
            .await?;
        Ok(Sent::decode_lookup(&raw(f, 3)?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_core::wire::owner::{entry_hash, MAX_ENTRIES, PAGE};

    const G: Id = [1; 16];
    const M: Id = [2; 16];
    const S: Id = [3; 16];

    /// `n` linked entries from the empty head, in pages of `PAGE`.
    fn pages(n: u64) -> Vec<Page> {
        let (mut seq, mut head) = (0u64, GENESIS);
        let mut all = Vec::new();
        for _ in 0..n {
            seq += 1;
            let intent = [seq as u8; 32];
            let sealed = seq.to_be_bytes().to_vec();
            let hash = entry_hash(G, M, S, seq, &head, &intent, &sealed, false);
            all.push(Entry {
                seq,
                prev: head,
                intent,
                sealed,
                hash,
                effect: false,
                receipt: None,
            });
            head = hash;
        }
        let chunks: Vec<Vec<Entry>> = all.chunks(PAGE).map(|c| c.to_vec()).collect();
        let last = chunks.len().saturating_sub(1);
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, entries)| Page {
                seq,
                head,
                entries,
                more: i < last,
            })
            .collect()
    }

    /// Read `pages` as a caller does: count each page's entries as they
    /// come, keep none, and take the head from the last page.
    fn read_all(pages: Vec<Page>) -> Result<(Head, u64)> {
        let mut read = OwnerPages::new(G, M, S);
        let mut seen = 0;
        for page in pages {
            assert_eq!(read.after(), page.entries.first().map_or(0, |e| e.seq - 1));
            let (entries, head) = read.push(page)?;
            for e in &entries {
                seen += 1;
                assert_eq!(e.seq, seen);
            }
            if let Some(head) = head {
                return Ok((head, seen));
            }
        }
        panic!("the read did not end");
    }

    #[test]
    fn a_stream_past_the_old_entry_cap_is_read_completely() {
        // Past 4,096: the old client refused the whole stream.
        for n in [MAX_ENTRIES + 1, 3 * MAX_ENTRIES] {
            let (head, seen) = read_all(pages(n)).unwrap();
            assert_eq!((head.seq, seen), (n, n));
        }
    }

    #[test]
    fn a_broken_or_endless_stream_is_refused() {
        let mut p = pages(200);
        // A page that says more but holds nothing never loops.
        let mut read = OwnerPages::new(G, M, S);
        let empty = Page {
            entries: Vec::new(),
            more: true,
            ..p[0].clone()
        };
        assert_eq!(read.push(empty), Err(Error::Invalid));
        // A page that does not follow on from the one before.
        let mut read = OwnerPages::new(G, M, S);
        assert!(read.push(p.remove(0)).unwrap().1.is_none());
        assert_eq!(read.push(p.remove(1)), Err(Error::Invalid));
        // A last page whose head is not where the chain ends: no head is
        // ever given, though every earlier page was fine.
        let mut p = pages(200);
        let mut read = OwnerPages::new(G, M, S);
        let last = p.len() - 1;
        p[last].head = [9; 32];
        for page in p.drain(..last) {
            assert!(read.push(page).unwrap().1.is_none());
        }
        assert_eq!(read.push(p.remove(0)), Err(Error::Invalid));
    }
}

#[cfg(test)]
mod append_frame_tests {
    use super::*;

    fn append(sealed: usize) -> Append {
        Append {
            owner: [1; 16],
            stream: [2; 16],
            expected: [3; 32],
            intent: [4; 32],
            sealed: vec![5; sealed],
            effect: false,
        }
    }

    /// The largest sealed entry whose frame still fits.
    fn largest() -> usize {
        (0..spaces_core::wire::SEND)
            .rev()
            .find(|&n| append_fits(&append(n).encode()))
            .unwrap()
    }

    #[test]
    fn an_entry_fits_up_to_one_send_frame_and_no_further() {
        let n = largest();
        // Most of the frame is the entry: framing costs little.
        assert!(n > spaces_core::wire::SEND - 256, "{n}");
        assert!(append_fits(&append(n).encode()));
        assert!(!append_fits(&append(n + 1).encode()));
        // Past the owner entry bound, and well past the frame: refused.
        assert!(!append_fits(
            &append(spaces_core::wire::owner::ENTRY).encode()
        ));
        assert!(!append_fits(&append(1 << 20).encode()));
    }
}
