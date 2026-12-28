//! `private.*` requests from an authenticated member socket (stage 4 draft).
//!
//! Every kind is refused with `access_denied` unless the private gate is
//! open; the server never sees plaintext, only signed ciphertext and key
//! records, which the store checks.
use spaces_core::wire::{
    self,
    private::{
        Change, Changed, Conversation, Entry, Key, List, Listed, Open, Opened, Rekey, Replier,
        Send as Reply, Sent, Start,
    },
};
use spaces_store::RemoteSession;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Room for the reply's framing.
const ROOM: usize = wire::FRAME - 1024;

fn open_gate() -> Result<()> {
    if crate::gate::enabled() {
        Ok(())
    } else {
        Err(spaces_store::Error::from(spaces_core::Error::Denied).into())
    }
}

fn fits(body: Vec<u8>) -> Result<Vec<u8>> {
    // Refused rather than cut short.
    if body.len() > ROOM {
        return Err(spaces_store::Error::from(spaces_core::Error::Limit).into());
    }
    Ok(body)
}

pub(crate) fn list(session: &RemoteSession<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate()?;
    let r = List::decode(body)?;
    let conversations = session
        .private_list(r.channel)?
        .into_iter()
        .map(|row| Conversation {
            id: row.id,
            channel: row.channel,
            under: row.under,
            count: row.count,
            repliers: row
                .repliers
                .into_iter()
                .map(|r| match r {
                    spaces_store::Replier::Member(member) => Replier { member, bot: None },
                    spaces_store::Replier::Bot { bot, member } => Replier {
                        member,
                        bot: Some(bot),
                    },
                })
                .collect(),
            reads_from: row.reads_from,
            readers: row.readers,
            bots: row.bots,
            epoch: row.epoch,
        })
        .collect();
    fits(Listed { conversations }.encode())
}

pub(crate) fn start(session: &RemoteSession<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate()?;
    let r = Start::decode(body)?;
    let seq = session.private_start(
        r.id, r.channel, r.under, &r.with, &r.bots, &r.first, &r.record,
    )?;
    Ok(Sent { seq }.encode())
}

pub(crate) fn send(session: &RemoteSession<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate()?;
    let r = Reply::decode(body)?;
    let seq = session.private_send(r.id, r.epoch, &r.signed)?;
    Ok(Sent { seq }.encode())
}

pub(crate) fn open(session: &RemoteSession<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate()?;
    let r = Open::decode(body)?;
    let (entries, keys) = session.private_open(r.id, r.after)?;
    let mut opened = Opened {
        entries: entries
            .into_iter()
            .map(|e| Entry {
                seq: e.seq,
                signed: e.signed,
            })
            .collect(),
        keys: keys
            .into_iter()
            .map(|(epoch, record)| Key { epoch, record })
            .collect(),
        more: false,
    };
    // Cut the oldest-first page to one frame; the reader asks again after
    // its last seq. Key records are never cut.
    let mut body = opened.encode();
    while body.len() > ROOM && opened.entries.len() > 1 {
        let keep = opened.entries.len() / 2;
        opened.entries.truncate(keep);
        opened.more = true;
        body = opened.encode();
    }
    fits(body)
}

pub(crate) fn add(session: &RemoteSession<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate()?;
    let r = Change::decode(body)?;
    let epoch = session.private_add(r.id, r.member)?;
    Ok(Changed { epoch }.encode())
}

pub(crate) fn remove(session: &RemoteSession<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate()?;
    let r = Change::decode(body)?;
    let epoch = session.private_remove(r.id, r.member)?;
    Ok(Changed { epoch }.encode())
}

pub(crate) fn rekey(session: &RemoteSession<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate()?;
    let r = Rekey::decode(body)?;
    session.private_rekey(r.id, r.epoch, &r.record)?;
    Ok(wire::private::rekeyed())
}
