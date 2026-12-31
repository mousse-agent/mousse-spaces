//! Requests on an authenticated `bot` socket. A bot lists and reads its
//! channels, reads who asks it, and replies. Nothing else.
use crate::gate::GateAnswers;
use spaces_core::wire::{
    self, bots, bytes, directory, ensure,
    messages::{self, Get, List, ROOM},
    optional_bytes, pack, text, Fields, Frame,
    Value::*,
};
use spaces_store::{BotSession, Extra};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The `ok` body for a bot login: bot ID, owner member, revision and mode.
pub(crate) fn opened(session: &BotSession<'_>) -> Result<Vec<u8>> {
    let me = session.identity()?;
    Ok(pack(vec![
        (1, bytes(&me.bot)),
        (2, bytes(&me.owner)),
        (6, Uint(me.revision)),
        (7, text("bot")),
    ]))
}

/// Answer one request on a bot socket. Kept out of line so the dispatch
/// frame stays small in debug builds.
#[inline(never)]
pub(crate) fn respond(
    session: BotSession<'_>,
    kind: &str,
    r: &Frame,
    now: u64,
    features: &crate::dispatch::Features,
) -> Result<Vec<u8>> {
    // A Group bot in a keeper-named Group: its right counts only as confirmed
    // at the gate's verified head (D5), asked at commit. A personal bot: its
    // owner's authorization (D2/D3).
    let rights = || {
        crate::gate_config::ensure_bot(&session);
        GateAnswers {
            group: session.group(),
        }
    };
    Ok(match kind {
        "channel.list" => {
            let (list, after, limit) = directory::List::parse(kind, &r.body)?;
            ensure(list == directory::List::Channels)?;
            let mut page = session.channel_list(after, limit)?;
            for item in &mut page.items {
                features.shown(&mut item.name);
            }
            features.fit(&mut page, wire::CONTROL);
            page.encode()
        }
        messages::LIST => session
            .listing(&List::decode(&r.body)?, ROOM, now)?
            .encode(),
        messages::GET => {
            let ask = Get::decode(&r.body)?;
            let got = session.messages(ask.channel, &ask.messages, ROOM, now)?;
            got.encode()
        }
        bots::FEED => session
            .feed(&bots::Ask::decode(&r.body)?, ROOM, now)?
            .encode(),
        bots::CHECK => {
            let (channel, reply) = bots::decode_check(&r.body)?;
            session.check(channel, &reply, Some(&mut rights()), now)?;
            pack(vec![])
        }
        // A bot reads the long bodies of messages it can read (`parts-v1`).
        "body.read" if features.parts => {
            crate::body::read(&r.body, |c, m, o| Ok(session.body_read(c, m, o, now)?))?
        }
        // A bot reads the files of a mention of it (`files-v1`), and never uploads.
        "file.read" if features.files => {
            crate::files::read(
                &r.body,
                |c, m, i, o| Ok(session.file_read(c, m, i, o, now)?),
            )?
        }
        "send" => {
            let mut f = Fields::decode(&r.body)?;
            let (signed, meta) = (f.bytes(1)?, f.bytes(2)?);
            let reply = bots::Reply::read(&mut f)?;
            let extension = optional_bytes(&mut f, 5)?;
            let context = optional_bytes(&mut f, 8)?;
            f.finish()?;
            // The mentions extension, only from a connection that agreed on it.
            ensure(extension.is_none() || features.unbounded)?;
            let extra = Extra {
                extension: extension.as_deref(),
                context: context.as_deref(),
                ..Extra::default()
            };
            let ack = session.send(&signed, &meta, extra, &reply, Some(&mut rights()), now)?;
            ack_body(&ack)
        }
        // Resolve a lost acknowledgement by message ID; never sends. An
        // unknown ID gets an empty reply, so the same draft may be sent again.
        "send.status" => {
            let mut f = Fields::decode(&r.body)?;
            let id = f.fixed(1)?;
            f.finish()?;
            match session.sent(id)? {
                Some(sent) => {
                    let mut body = ack_fields(&sent.ack);
                    // Retention removed the reply after it committed.
                    body.push((5, Uint(u64::from(sent.purged))));
                    pack(body)
                }
                None => pack(vec![]),
            }
        }
        _ => return Err(wire::Invalid.into()),
    })
}

fn ack_fields(ack: &spaces_store::Ack) -> Vec<(u64, wire::Value)> {
    vec![
        (1, bytes(&ack.id)),
        (2, Uint(ack.seq)),
        (3, Uint(ack.seq)),
        (4, Uint(ack.committed)),
    ]
}

pub(crate) fn ack_body(ack: &spaces_store::Ack) -> Vec<u8> {
    pack(ack_fields(ack))
}

/// The longest prefix of a page's rows whose signed bytes fit one reply
/// frame, and always the first row. With file records (up to
/// `files::RECORD` each) twelve rows can outgrow a frame; the page's cursor
/// then names the last row kept, so the next page goes on from there.
pub(crate) fn fit<T>(mut rows: Vec<T>, size: impl Fn(&T) -> usize) -> Vec<T> {
    let mut used = 0;
    let keep = rows
        .iter()
        .take_while(|r| {
            used += size(r) + wire::ROW_OVERHEAD;
            used <= wire::ROWS
        })
        .count()
        .max(1);
    rows.truncate(keep);
    rows
}

/// Bytes a history row puts in a reply.
pub(crate) fn entry_size(
    r: &spaces_store::Entry,
    unbounded: bool,
    files_ok: bool,
    parts_ok: bool,
) -> usize {
    r.signed.len()
        + r.meta.as_ref().map_or(0, Vec::len)
        + if unbounded {
            r.extension.as_ref().map_or(0, Vec::len)
        } else {
            0
        }
        + if files_ok {
            r.files.as_ref().map_or(0, Vec::len)
        } else {
            0
        }
        + if parts_ok {
            r.body.as_ref().map_or(0, Vec::len)
        } else {
            0
        }
}

/// One history row. Older clients read fields 1-3 and ignore the annotation;
/// the mentions extension (field 5) goes only to an `unbounded-v1` reader and
/// the file record (field 7) only to a connection with `files-v1`, and a long
/// body's record (field 6) only to one with `parts-v1`.
pub(crate) fn history_row(
    r: spaces_store::Entry,
    unbounded: bool,
    files_ok: bool,
    parts_ok: bool,
) -> wire::Value {
    let mut row = vec![
        (1, Uint(r.seq)),
        (2, Uint(r.committed)),
        (3, Bytes(r.signed)),
    ];
    if let Some(meta) = r.meta {
        row.push((4, Bytes(meta)));
    }
    if let (true, Some(extension)) = (unbounded, r.extension) {
        row.push((5, Bytes(extension)));
    }
    if let (true, Some(body)) = (parts_ok, r.body) {
        row.push((6, Bytes(body)));
    }
    if let (true, Some(files)) = (files_ok, r.files) {
        row.push((7, Bytes(files)));
    }
    Map(row)
}

#[cfg(test)]
mod tests {
    use super::fit;
    use spaces_core::wire::{row_fits, FRAME, ROWS, ROW_OVERHEAD};

    /// A page of twelve large rows (message, annotation, extension, root
    /// message, root annotation and file record each counted) is cut where
    /// the next row would pass the budget, and paging on from the last kept
    /// cursor reads every row once, in order.
    #[test]
    fn fit_cuts_at_the_budget_and_the_next_page_goes_on_from_there() {
        // (cursor, bytes): a mix of small rows and rows near a third of a frame.
        let rows: Vec<(u64, usize)> = (1..=30u64)
            .map(|c| (c, if c % 3 == 0 { FRAME / 3 } else { 20 * 1024 }))
            .collect();
        let size = |r: &(u64, usize)| r.1;
        let budget = spaces_core::wire::ROWS;
        let mut after = 0;
        let mut seen = Vec::new();
        while let Some(start) = rows.iter().position(|r| r.0 > after) {
            let page: Vec<_> = rows[start..].iter().take(12).copied().collect();
            let kept = fit(page.clone(), size);
            assert!(!kept.is_empty());
            assert_eq!(kept[..], page[..kept.len()]);
            let used: usize = kept.iter().map(|r| r.1 + ROW_OVERHEAD).sum();
            assert!(used <= budget || kept.len() == 1);
            // The next row would not have fit.
            if let Some(next) = page.get(kept.len()) {
                assert!(used + next.1 + ROW_OVERHEAD > budget);
            }
            seen.extend(kept.iter().map(|r| r.0));
            after = kept.last().unwrap().0;
        }
        assert_eq!(seen, (1..=30).collect::<Vec<_>>());
        // One row too large alone still comes, on its own page.
        let huge = vec![(1u64, FRAME), (2, 10)];
        assert_eq!(fit(huge, size), [(1, FRAME)]);
    }

    /// The row rule at its exact boundary, and `fit` agrees with it: a row
    /// that fits alone is the whole page, together with nothing else.
    #[test]
    fn a_row_fits_up_to_the_page_budget_and_no_further() {
        let max = ROWS - ROW_OVERHEAD;
        assert!(row_fits(max));
        assert!(!row_fits(max + 1));
        assert!(!row_fits(usize::MAX));
        let size = |r: &(u64, usize)| r.1;
        assert_eq!(fit(vec![(1u64, max), (2, 0)], size), [(1, max)]);
        assert_eq!(fit(vec![(1u64, max - ROW_OVERHEAD), (2, 0)], size).len(), 2);
    }
}
