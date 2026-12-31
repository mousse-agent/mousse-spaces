//! Requests on an authenticated `bot` socket. A bot lists and reads its
//! channels, reads people's (and, when it asks, other bots') mentions of it
//! and posts replies. Nothing else.
use spaces_core::wire::{
    self, bytes, count, directory::List, ensure, pack, text, Fields, Frame, Value::*,
};
use spaces_store::BotSession;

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
    let (floor_ok, roles_ok, unbounded) = (features.floor, features.roles, features.unbounded);
    let files_ok = features.files;
    let parts_ok = features.parts;
    Ok(match kind {
        "channel.list" => {
            let (list, after, limit) = List::parse(kind, &r.body)?;
            ensure(list == List::Channels)?;
            let mut page = session.channel_list(after, limit)?;
            for item in &mut page.items {
                features.shown(&mut item.name);
            }
            features.fit(&mut page, wire::CONTROL);
            page.encode()
        }
        "history" => {
            let mut f = Fields::decode(&r.body)?;
            let channel = f.fixed(1)?;
            let before = match f.optional(2) {
                None => None,
                Some(Uint(n)) if n <= wire::MAX => Some(n),
                _ => return Err(wire::Invalid.into()),
            };
            let limit = count(&mut f, 3)?;
            f.finish()?;
            let mut page = session.history(channel, before, limit)?;
            page.rows = fit(page.rows, |r| entry_size(r, unbounded, files_ok, parts_ok));
            // As for people: a client that cannot read a retention gap gets
            // a clear error, and one that can gets the floor.
            if page.floor > 0 && !floor_ok {
                return Err(crate::dispatch::UpdateRequired.into());
            }
            let mut result = vec![(3, Uint(page.head)), (4, Uint(1))];
            if page.floor > 0 {
                result.push((5, Uint(page.floor)));
            }
            if let Some(row) = page.rows.last().filter(|r| r.seq > page.floor + 1) {
                result.push((2, Uint(row.seq)))
            }
            let rows = page
                .rows
                .into_iter()
                .map(|r| history_row(r, unbounded, files_ok, parts_ok))
                .collect();
            result.push((1, Array(rows)));
            pack(result)
        }
        "mentions" => {
            let mut f = Fields::decode(&r.body)?;
            let after = match f.optional(1) {
                None => 0,
                Some(Uint(n)) if n <= wire::MAX => n,
                _ => return Err(wire::Invalid.into()),
            };
            let limit = count(&mut f, 2)?;
            // Bots' mentions too (`bot-asks-v1`): only for a bot that asks.
            let bots = match f.optional(3) {
                None => false,
                Some(Uint(1)) => true,
                _ => return Err(wire::Invalid.into()),
            };
            f.finish()?;
            let rows = session.mentions_with(after, limit, bots)?;
            // A bot named only in the extension can't see why in the v1
            // annotation it reads (field 6 is required): it must update.
            // Skipping the row would lose the request silently. Bots' rows
            // come only to a bot that asked for them.
            if !unbounded && rows.iter().any(|m| !m.in_annotation) {
                return Err(crate::dispatch::UpdateRequired.into());
            }
            let rows = fit(rows, |m| {
                m.signed.len()
                    + m.meta.len()
                    + if unbounded {
                        m.extension.as_ref().map_or(0, Vec::len)
                    } else {
                        0
                    }
                    + m.ask
                        .as_ref()
                        .map_or(0, |a| a.root.len() + a.root_meta.len())
                    + if files_ok {
                        m.files.as_ref().map_or(0, Vec::len)
                    } else {
                        0
                    }
                    + if parts_ok {
                        m.body.as_ref().map_or(0, Vec::len)
                    } else {
                        0
                    }
            });
            // The newest cursor lets a fresh runner skip catch-up mentions.
            let mut result = vec![(3, Uint(session.mention_head()?))];
            if let Some(last) = rows.last() {
                result.push((2, Uint(last.cursor)));
            }
            let rows = rows
                .into_iter()
                .map(|m| {
                    let mut row = vec![
                        (1, Uint(m.cursor)),
                        (2, bytes(&m.channel)),
                        (3, Uint(m.seq)),
                        (4, Uint(m.committed)),
                        (5, Bytes(m.signed)),
                        (6, Bytes(m.meta)),
                    ];
                    // Only for a client that reads it: older ones refuse unknown fields.
                    if roles_ok {
                        row.push((7, Uint(u64::from(m.allowed))));
                    }
                    if let (true, Some(extension)) = (unbounded, m.extension) {
                        row.push((8, Bytes(extension)));
                    }
                    // A bot's mention: the person's message it descends from.
                    if let Some(ask) = m.ask {
                        row.push((
                            9,
                            Map(vec![(1, Bytes(ask.root)), (2, Bytes(ask.root_meta))]),
                        ));
                    }
                    // The file record, as on history rows (`files-v1`).
                    if let (true, Some(files)) = (files_ok, m.files) {
                        row.push((10, Bytes(files)));
                    }
                    // A long message's body record (`parts-v1`): the bot
                    // reads the body with `body.read`.
                    if let (true, Some(body)) = (parts_ok, m.body) {
                        row.push((11, Bytes(body)));
                    }
                    Map(row)
                })
                .collect();
            result.push((1, Array(rows)));
            pack(result)
        }
        // A bot reads the long bodies of messages it can read (`parts-v1`).
        "body.read" if parts_ok => {
            crate::body::read(&r.body, |c, m, o| Ok(session.body_read(c, m, o, now)?))?
        }
        // A bot reads the files of a mention of it (`files-v1`), and never uploads.
        "file.read" if files_ok => {
            crate::files::read(
                &r.body,
                |c, m, i, o| Ok(session.file_read(c, m, i, o, now)?),
            )?
        }
        "send" => {
            let (signed, meta, reply_to, authorization, extension, expected) =
                bot_send_body(&r.body, unbounded)?;
            // A Group bot in a keeper-named Group: its right counts only as
            // confirmed at the gate's verified head (D5), asked at commit. A
            // personal bot: its owner's authorization (D2/D3).
            crate::gate_config::ensure_bot(&session);
            let mut answers = crate::gate::GateAnswers {
                group: session.group(),
            };
            let ack = session.send_guarded(
                &signed,
                &meta.ok_or(wire::Invalid)?,
                extension.as_deref(),
                reply_to,
                Some(&mut answers),
                authorization.as_deref(),
                expected,
                now,
            )?;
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

fn ack_body(ack: &spaces_store::Ack) -> Vec<u8> {
    pack(ack_fields(ack))
}

/// A `send` body: the signed message and an optional signed annotation.
/// A bot's `send`: the signed message, its annotation and, as field 3, the
/// mention it answers.
/// The signed message, its annotation, the mention it answers, the owner's
/// authorization, the mentions extension and, as field 8
/// (`guarded-send-v1`), the Group revision it may commit at only.
type BotSend = (
    Vec<u8>,
    Option<Vec<u8>>,
    Option<spaces_core::Id>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<u64>,
);

/// The mentions extension in `send` field 5, only from a connection that
/// negotiated `unbounded-v1`: any other keeps today's admission and refuses it.
fn extension(f: &mut Fields, unbounded: bool) -> Result<Option<Vec<u8>>> {
    match f.optional(5) {
        None => Ok(None),
        Some(Bytes(raw)) if unbounded => Ok(Some(raw)),
        Some(_) => Err(wire::Invalid.into()),
    }
}

/// `send` field 8 (`guarded-send-v1`): the Group revision the message may
/// commit at only.
fn expected(f: &mut Fields) -> Result<Option<u64>> {
    match f.optional(8) {
        None => Ok(None),
        Some(Uint(n)) if n <= wire::MAX => Ok(Some(n)),
        Some(_) => Err(wire::Invalid.into()),
    }
}

fn bot_send_body(body: &[u8], unbounded: bool) -> Result<BotSend> {
    let mut f = Fields::decode(body)?;
    let signed = f.bytes(1)?;
    let meta = match f.optional(2) {
        None => None,
        Some(Bytes(raw)) => Some(raw),
        Some(_) => return Err(wire::Invalid.into()),
    };
    let reply_to = match f.optional(3) {
        None => None,
        Some(Bytes(raw)) => Some(raw.try_into().map_err(|_| wire::Invalid)?),
        Some(_) => return Err(wire::Invalid.into()),
    };
    // A personal bot's owner authorization (`wire::answer`, PENDING REVIEW).
    let authorization = match f.optional(4) {
        None => None,
        Some(Bytes(raw)) if raw.len() <= wire::answer::MAX => Some(raw),
        Some(_) => return Err(wire::Invalid.into()),
    };
    let extension = extension(&mut f, unbounded)?;
    let expected = expected(&mut f)?;
    f.finish()?;
    Ok((signed, meta, reply_to, authorization, extension, expected))
}

/// A person's `send`: the signed message, its annotation, from an
/// `unbounded-v1` connection the mentions extension, and with `files-v1` the
/// signed file record (field 3) with its upload IDs in record order (field
/// 4). Fields 3 and 4 come together or not at all. With `parts-v1`, a long
/// body's signed record (field 6) and its upload ID (field 7), together.
/// With `guarded-send-v1`, field 8: the Group revision it commits at only.
type PersonSend = (
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<(Vec<u8>, Vec<spaces_core::Id>)>,
    Option<(Vec<u8>, spaces_core::Id)>,
    Option<u64>,
);

pub(crate) fn send_body(body: &[u8], unbounded: bool, parts: bool) -> Result<PersonSend> {
    let mut f = Fields::decode(body)?;
    let signed = f.bytes(1)?;
    let meta = match f.optional(2) {
        None => None,
        Some(Bytes(raw)) => Some(raw),
        Some(_) => return Err(wire::Invalid.into()),
    };
    let files = match (f.optional(3), f.optional(4)) {
        (None, None) => None,
        // No count cap: the frame bounds the IDs, and the caller checks the
        // record against `files::RECORD` once files are negotiated.
        (Some(Bytes(record)), Some(Array(ids))) => {
            let uploads = ids
                .into_iter()
                .map(|v| match v {
                    Bytes(raw) => raw.try_into().map_err(|_| wire::Invalid),
                    _ => Err(wire::Invalid),
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Some((record, uploads))
        }
        _ => return Err(wire::Invalid.into()),
    };
    let extension = extension(&mut f, unbounded)?;
    let long = match (f.optional(6), f.optional(7)) {
        (None, None) => None,
        (Some(Bytes(record)), Some(Bytes(upload))) if parts => {
            Some((record, upload.try_into().map_err(|_| wire::Invalid)?))
        }
        _ => return Err(wire::Invalid.into()),
    };
    let expected = expected(&mut f)?;
    f.finish()?;
    Ok((signed, meta, extension, files, long, expected))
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
