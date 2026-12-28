//! Raise an approval card when a private-conversation request reaches this
//! owner's personal bot, exactly once per request.
//!
//! The trigger is the watch: when a Group's watch reports a private change
//! (`groups.changed`, `what: "private"`, with the conversation), the
//! desktop runner calls [`raise`] for that conversation; when a watch
//! starts, for every conversation, so replies that arrived while this
//! profile was not running are raised after a restart.
//!
//! A scan reads each conversation that holds one of this member's personal
//! bots (that this profile runs) from its durable cursor. Every new reply
//! written by another person is a candidate; the engine's `propose` decides
//! (its context comes only from verified reads: a channel request, another
//! owner's bot, an asker who left or may no longer ask the bot, all give no
//! card). A request is written to the durable `approval_raised` table once
//! it settled, with a card or void, and never proposed again; the cursor
//! moves past a reply only once it settled. Anything that cannot be checked
//! now (no verified policy state, a server that does not answer) settles
//! nothing, and the next scan tries again from the same place.
//!
//! A reply that carries signed asks (`asks.rs`) is verified, and its asks
//! imported, before it is proposed and before the cursor moves past it: a
//! payload that does not verify settles void (no card, ever), one that
//! cannot be checked now (the asker's devices not readable) settles nothing.
//! A reply with no payload is proposed as before; its live checks are
//! `propose`'s.
//!
//! A scan of every conversation (a watch starting, so also after a restart)
//! first announces again each draft job still waiting for the owner's
//! desktop (`groups.approvals.draft.needed`), read from the owner's own
//! stream where the job was stored before it was first announced.
//!
//! A Plus-hosted Group is scanned the same way, through its member session.
//! Its bots act only with their own `bot` pass (never the member pass), and
//! a card for an owner-only release is published as the bot. So once a scan
//! finds a reply to propose, and before anything is opened as a bot,
//! imported or written, every pass it needs is checked (the member pass and each run
//! bot's own pass, as `groups.approvals.*` checks them). A missing or
//! refused one is asked for with `pass.needed` (the runner emits it with
//! the watch's events, to a version 2 parent only) and nothing settles: the
//! cursor stays, and a later scan proposes from the same place. A scan with
//! nothing to propose asks for no bot pass.
use super::approvals::Approvals;
use super::asks::{self, Carried};
use super::authority::Authority;
use super::owner_stream::{ApprovalIo, OwnerIo};
use super::{connect, owner_ops, private, Profile};
use crate::{profile::Home, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use spaces_core::Id;

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS approval_raise_cursors (
            scope TEXT NOT NULL,
            conversation BLOB NOT NULL CHECK(length(conversation)=16),
            seq INTEGER NOT NULL CHECK(seq>=0),
            PRIMARY KEY(scope,conversation)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS approval_raised (
            scope TEXT NOT NULL,
            request TEXT NOT NULL CHECK(length(request)=32),
            outcome TEXT NOT NULL CHECK(outcome IN ('card','void')),
            PRIMARY KEY(scope,request)
         ) STRICT;",
    )?;
    Ok(())
}

/// Whether `request` already settled in this Group.
pub(crate) fn raised(db: &Connection, scope: &str, request: &str) -> Result<bool> {
    tables(db)?;
    Ok(db
        .query_row(
            "SELECT 1 FROM approval_raised WHERE scope=? AND request=?",
            params![scope, request],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Record that `request` settled; the first outcome stands.
pub(crate) fn mark(db: &Connection, scope: &str, request: &str, outcome: Settled) -> Result<()> {
    let outcome = match outcome {
        Settled::Card => "card",
        Settled::Void => "void",
        Settled::Retry => return Ok(()),
    };
    tables(db)?;
    db.execute(
        "INSERT OR IGNORE INTO approval_raised(scope,request,outcome) VALUES(?,?,?)",
        params![scope, request, outcome],
    )?;
    Ok(())
}

/// The last sequence of `conversation` that settled.
pub(crate) fn cursor(db: &Connection, scope: &str, conversation: &Id) -> Result<u64> {
    tables(db)?;
    let at: Option<i64> = db
        .query_row(
            "SELECT seq FROM approval_raise_cursors WHERE scope=? AND conversation=?",
            params![scope, conversation],
            |r| r.get(0),
        )
        .optional()?;
    Ok(at.and_then(|n| u64::try_from(n).ok()).unwrap_or(0))
}

/// Move the cursor forward to `seq`; never back.
pub(crate) fn advance(db: &Connection, scope: &str, conversation: &Id, seq: u64) -> Result<()> {
    tables(db)?;
    let seq = i64::try_from(seq).map_err(|_| crate::STORAGE)?;
    db.execute(
        "INSERT INTO approval_raise_cursors(scope,conversation,seq) VALUES(?1,?2,?3)
         ON CONFLICT(scope,conversation) DO UPDATE SET seq=max(seq, excluded.seq)",
        params![scope, conversation, seq],
    )?;
    Ok(())
}

/// What one `propose` came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// A card is there (new, or the one the engine already held).
    Card,
    /// Not a request this owner decides, or no longer one: never again.
    Void,
    /// Could not be checked now: try again from the same place.
    Retry,
}

pub(crate) fn settle(result: &Result<Value>) -> Settled {
    match result {
        Ok(_) => Settled::Card,
        Err(e) if matches!(e.code(), "approval_void" | "expired") => Settled::Void,
        Err(_) => Settled::Retry,
    }
}

/// One reply a scan found: its conversation and sequence, and its request
/// ID when it is another person's reply not yet settled.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Found {
    conversation: Id,
    seq: u64,
    request: Option<String>,
    /// The signed asks such a reply carries, with what they are checked against.
    ask: Option<Ask>,
}

/// A candidate reply's carried asks and the reply as it was opened.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ask {
    carried: Carried,
    member: Id,
    author: spaces_core::PublicKey,
    message: Id,
    created: u64,
    bot: Option<Id>,
    mentions: Vec<Id>,
    channel: Id,
    /// The readers of the epoch it was sealed in (its verified key record).
    sealed: Option<Vec<Id>>,
    readers: Vec<Id>,
    bots: Vec<Id>,
    /// This member's personal bots this profile runs.
    mine: Vec<Id>,
}

/// Whether a reply's carried asks let it go on to `propose`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    Go,
    Void,
    Retry,
}

/// Verify a reply's carried asks against the asker's devices now, and
/// import them (persisted before any cursor moves).
async fn gate(
    client: &mut private::Session<'_>,
    db: &mut Connection,
    handle: &str,
    group: Id,
    conversation: Id,
    ask: &Ask,
    now: u64,
) -> Gate {
    let slips = match &ask.carried {
        Carried::Nothing => return Gate::Go,
        Carried::Malformed => return Gate::Void,
        Carried::Asks(slips) => slips,
    };
    let devices = match client.member_device_keys(&[ask.member], ask.channel).await {
        Ok(devices) => devices,
        Err(spaces_client::Error::Denied | spaces_client::Error::Invalid) => return Gate::Void,
        Err(_) => return Gate::Retry,
    };
    let delivered = asks::Delivered {
        group,
        conversation,
        member: ask.member,
        author: ask.author,
        message: ask.message,
        created: ask.created,
        bot: ask.bot,
        mentions: &ask.mentions,
        sealed_readers: ask.sealed.as_deref(),
        readers: &ask.readers,
        bots: &ask.bots,
        mine: &ask.mine,
        now,
    };
    let verdict = asks::verify(&delivered, slips, &devices)
        .and_then(|received| asks::import(db, handle, &received));
    match verdict {
        Ok(_) => Gate::Go,
        Err(e) if matches!(e.code(), "approval_void" | "expired") => Gate::Void,
        Err(_) => Gate::Retry,
    }
}

/// Raise cards for new requests in `handle`'s private conversations (only
/// `only`, or all), and return how many settled with a card. The
/// `groups.changed` notices for cards it drew go out with the profile's
/// events.
pub(crate) async fn raise(profile: &mut Profile, handle: &str, only: Option<Id>) -> Result<usize> {
    let Some(entry) = profile.groups.iter().find(|g| g.handle == handle) else {
        return Ok(0);
    };
    let hosted = matches!(entry.home, Home::Plus(_));
    // A hosted Group only where this session may reach it (never the phone).
    if owner_ops::route(hosted, profile.hosted_visible).is_none() {
        return Ok(0);
    }
    let group = entry.group;
    if only.is_none() {
        // Its outcome never changes the scan's: a job not announced now is
        // announced by the next watch.
        let _ = resume(profile, handle).await;
    }
    let now = spaces_client::now()?;
    // No verified policy state: nothing settles now.
    let Ok(policy) = owner_ops::group_policy(profile, handle, now).await else {
        return Ok(0);
    };
    let found = scan(profile, handle, only).await?;
    if found.iter().all(|f| f.request.is_none()) {
        for f in &found {
            advance(&profile.db, handle, &f.conversation, f.seq)?;
        }
        return Ok(0);
    }
    let seats = if hosted {
        // Every pass first, before any bot session or write: a missing one
        // is asked for and nothing settles now.
        let reach = [(handle.to_owned(), group, owner_ops::Route::Hosted)];
        if owner_ops::hosted_passes_missing(profile, &reach)? {
            return Ok(0);
        }
        match owner_ops::hosted_seats(profile, handle, group).await {
            Ok(seats) => seats,
            // The node refused a bot pass: dropped and asked for again.
            Err(_) => return Ok(0),
        }
    } else {
        owner_ops::self_hosted_seats(profile, handle, group).await
    };
    let seal = private::seal_key(&profile.db, handle)?;
    let mut client = connect(&profile.groups, handle).await?;
    // Carried asks first, each verified and imported once.
    let mut gates = Vec::with_capacity(found.len());
    for f in &found {
        gates.push(match (&f.request, &f.ask) {
            (Some(_), Some(ask)) => {
                gate(
                    &mut client,
                    &mut profile.db,
                    handle,
                    group,
                    f.conversation,
                    ask,
                    now,
                )
                .await
            }
            _ => Gate::Go,
        });
    }
    let authority = Authority::of_session(&mut client).await;
    let general = owner_ops::general(&mut client).await?;
    let io = OwnerIo::new(&mut client, handle.to_owned(), seal, general, authority);
    let mut ports = ApprovalIo::new(io, seats, None, Some(policy));
    let mut engine = Approvals::new(&mut ports);
    let mut cards = 0;
    let mut stuck: Vec<Id> = Vec::new();
    for (f, checked) in found.iter().zip(&gates) {
        if stuck.contains(&f.conversation) {
            continue;
        }
        if let Some(request) = &f.request {
            let outcome = match checked {
                Gate::Go => settle(&engine.propose(request).await),
                Gate::Void => Settled::Void,
                Gate::Retry => Settled::Retry,
            };
            if outcome == Settled::Retry {
                // Keep this conversation's cursor before this reply.
                stuck.push(f.conversation);
                continue;
            }
            if outcome == Settled::Card {
                cards += 1;
            }
            mark(&profile.db, handle, request, outcome)?;
        }
        advance(&profile.db, handle, &f.conversation, f.seq)?;
    }
    // Owner-only replies still due (a restart between supply and
    // publication): each goes out at most once, checked again first.
    let _ = engine.release().await;
    let events = engine.events();
    drop(engine);
    drop(ports);
    drop(client);
    profile.permission_events.extend(events);
    Ok(cards)
}

/// Announce every draft job still pending in `handle` again, where this
/// session may reach it (never a hosted Group on the phone).
pub(crate) async fn announce(profile: &mut Profile, handle: &str) -> Result<()> {
    let Some(entry) = profile.groups.iter().find(|g| g.handle == handle) else {
        return Ok(());
    };
    let hosted = matches!(entry.home, Home::Plus(_));
    if owner_ops::route(hosted, profile.hosted_visible).is_none() {
        return Ok(());
    }
    // A hosted Group with no live member pass is not connected to: the
    // announcement runs after the hello reply, so a pass request from it
    // would land on whatever request the desktop sent next. It waits for
    // the first matching live `open` pass instead (`announce_waiting`).
    if let Some(h) = entry.hosted() {
        if !h.holds_live_pass() {
            if owner_ops::runs_personal(&profile.db, handle) {
                h.wait_announce();
            }
            return Ok(());
        }
    }
    resume(profile, handle).await
}

/// After an accepted `open` pass for the hosted Group `handle`: the draft
/// announcement the hello skipped for it runs now, once. Only with that pass
/// live (one too close to expiry keeps it waiting), so it asks for nothing.
pub(crate) async fn announce_waiting(profile: &mut Profile, handle: &str) -> Result<()> {
    let Some(entry) = profile.groups.iter().find(|g| g.handle == handle) else {
        return Ok(());
    };
    let Some(h) = entry.hosted() else {
        return Ok(());
    };
    if owner_ops::route(true, profile.hosted_visible).is_none()
        || !h.holds_live_pass()
        || !h.take_announce()
    {
        return Ok(());
    }
    let out = resume(profile, handle).await;
    if out.is_err() {
        // Not announced (the node refused the pass, or did not answer): it
        // waits for the next live pass, and this supply's reply carries no
        // pass request of its own; the next call that needs the pass asks.
        if let Some(h) = profile
            .groups
            .iter()
            .find(|g| g.handle == handle)
            .and_then(|g| g.hosted())
        {
            h.take_need();
            h.wait_announce();
        }
    }
    out
}

/// Announce every draft job still pending in `handle`, again: the owner's
/// own stream only, no bot session and nothing written.
async fn resume(profile: &mut Profile, handle: &str) -> Result<()> {
    // Jobs exist only for a personal bot this profile runs: no network
    // otherwise.
    if !owner_ops::runs_personal(&profile.db, handle) {
        return Ok(());
    }
    let seal = private::seal_key(&profile.db, handle)?;
    let mut client = connect(&profile.groups, handle).await?;
    if !client.supports_private() {
        return Ok(());
    }
    let authority = Authority::of_session(&mut client).await;
    let general = owner_ops::general(&mut client).await?;
    let io = OwnerIo::new(&mut client, handle.to_owned(), seal, general, authority);
    let mut ports = ApprovalIo::new(io, Vec::new(), None, None);
    let mut engine = Approvals::new(&mut ports);
    engine.announce().await?;
    let events = engine.events();
    drop(engine);
    drop(ports);
    drop(client);
    profile.permission_events.extend(events);
    Ok(())
}

/// The replies after each conversation's cursor, oldest first per
/// conversation, in conversations holding one of this member's personal
/// bots that this profile runs.
async fn scan(profile: &mut Profile, handle: &str, only: Option<Id>) -> Result<Vec<Found>> {
    let seal = private::seal_key(&profile.db, handle)?;
    let mut client = connect(&profile.groups, handle).await?;
    if !client.supports_private() {
        return Ok(Vec::new());
    }
    let d = client.group_directory().await?;
    let me = d.my_member_id;
    let runs = run_bots(&profile.db, handle)?;
    let bot_authors = bot_authors(&profile.db, handle)?;
    let mine: Vec<Id> = d
        .bots
        .iter()
        .filter(|b| b.personal && b.owner_member_id == me && runs.contains(&b.id))
        .map(|b| b.id)
        .collect();
    if mine.is_empty() {
        return Ok(Vec::new());
    }
    let mut conversations = Vec::new();
    match only {
        Some(id) => match private::find(&mut client, &d, id).await {
            Ok(c) => conversations.push(c),
            Err(_) => return Ok(Vec::new()),
        },
        None => {
            for channel in &d.channels {
                conversations.extend(client.private_list(channel.id).await?);
            }
        }
    }
    let mut found = Vec::new();
    for c in conversations {
        if !c.bots.iter().any(|b| mine.contains(b)) {
            continue;
        }
        let from = cursor(&profile.db, handle, &c.id)?;
        if c.head <= from {
            continue;
        }
        let opened = client.private_open(c.id, from, &seal).await?;
        let mut replies: Vec<_> = opened.replies.iter().filter(|r| r.seq > from).collect();
        replies.sort_by_key(|r| r.seq);
        // The owner's own reply counts only where it may be owner-only:
        // this conversation is exactly them and one personal bot of theirs
        // run here. `propose` and the release rule still decide.
        let alone = owner_alone(&c.readers, &c.bots, me, &mine);
        for r in replies {
            let request = hex::encode(r.message.id);
            // A bot's published reply is signed by the bot's key under its
            // owner's member ID (the wire does not name the bot): never the
            // owner's own question.
            let own = r.message.member == me && !bot_authors.contains(&r.message.author);
            let candidate = r.bot.is_none()
                && (r.message.member != me || (alone && own))
                && !raised(&profile.db, handle, &request)?;
            let carried = asks::decode(r.data.as_deref());
            let ask = (candidate && carried != Carried::Nothing).then(|| Ask {
                carried,
                member: r.message.member,
                author: r.message.author,
                message: r.message.id,
                created: r.message.created,
                bot: r.bot,
                mentions: r.mentions.clone(),
                channel: c.channel,
                sealed: opened
                    .readers
                    .get(&r.epoch)
                    .map(|(readers, _)| readers.clone()),
                readers: c.readers.clone(),
                bots: c.bots.clone(),
                mine: mine.clone(),
            });
            found.push(Found {
                conversation: c.id,
                seq: r.seq,
                request: candidate.then_some(request),
                ask,
            });
        }
    }
    Ok(found)
}

/// A private conversation of exactly this member and one personal bot of
/// theirs that this profile runs: where their own reply may be owner-only.
fn owner_alone(readers: &[Id], bots: &[Id], me: Id, mine: &[Id]) -> bool {
    readers == [me] && matches!(bots, [bot] if mine.contains(bot))
}

/// The public keys of every bot key this profile holds in `scope`: what its
/// bots' published replies are signed with.
fn bot_authors(db: &Connection, scope: &str) -> Result<Vec<spaces_core::PublicKey>> {
    let mut q = db.prepare("SELECT secret FROM bot_keys WHERE scope=? AND secret IS NOT NULL")?;
    let rows = q.query_map([scope], |r| r.get::<_, [u8; 32]>(0))?;
    let mut keys = Vec::new();
    for secret in rows {
        if let Ok(key) = mousse_net_core::identity::SoftwareKey::from_secret_bytes(&secret?) {
            keys.push(key.public_key());
        }
    }
    Ok(keys)
}

/// The bots this profile runs in `scope`.
fn run_bots(db: &Connection, scope: &str) -> Result<Vec<Id>> {
    let mut q = db.prepare(
        "SELECT bot FROM bot_keys WHERE scope=? AND bot IS NOT NULL AND removed=0 AND secret IS NOT NULL",
    )?;
    let rows = q.query_map([scope], |r| r.get::<_, Id>(0))?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Failure;

    const REQ: &str = "0102030405060708090a0b0c0d0e0f10";

    #[test]
    fn only_the_owner_alone_with_their_own_bot_lets_their_reply_through() {
        let (me, jo, bot, other) = ([1; 16], [2; 16], [3; 16], [4; 16]);
        assert!(owner_alone(&[me], &[bot], me, &[bot]));
        // Another reader, another bot, a bot not run here, no bot.
        assert!(!owner_alone(&[me, jo], &[bot], me, &[bot]));
        assert!(!owner_alone(&[me], &[bot, other], me, &[bot, other]));
        assert!(!owner_alone(&[me], &[other], me, &[bot]));
        assert!(!owner_alone(&[me], &[], me, &[bot]));
        // Someone else's conversation with the bot.
        assert!(!owner_alone(&[jo], &[bot], me, &[bot]));
    }

    #[test]
    fn a_request_settles_once_and_stays_settled_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.sqlite");
        {
            let db = Connection::open(&path).unwrap();
            assert!(!raised(&db, "g", REQ).unwrap());
            mark(&db, "g", REQ, Settled::Card).unwrap();
            // The first outcome stands; a later one changes nothing.
            mark(&db, "g", REQ, Settled::Void).unwrap();
            assert!(raised(&db, "g", REQ).unwrap());
            // Another Group's request of the same ID is its own.
            assert!(!raised(&db, "other", REQ).unwrap());
        }
        // A restart: the same file, a new connection.
        let db = Connection::open(&path).unwrap();
        assert!(raised(&db, "g", REQ).unwrap());
        let outcome: String = db
            .query_row(
                "SELECT outcome FROM approval_raised WHERE scope='g' AND request=?",
                [REQ],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(outcome, "card");
    }

    #[test]
    fn a_retry_settles_nothing() {
        let db = Connection::open_in_memory().unwrap();
        mark(&db, "g", REQ, Settled::Retry).unwrap();
        assert!(!raised(&db, "g", REQ).unwrap());
    }

    #[test]
    fn the_cursor_only_moves_forward_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.sqlite");
        let c = [7; 16];
        {
            let db = Connection::open(&path).unwrap();
            assert_eq!(cursor(&db, "g", &c).unwrap(), 0);
            advance(&db, "g", &c, 5).unwrap();
            advance(&db, "g", &c, 3).unwrap();
            assert_eq!(cursor(&db, "g", &c).unwrap(), 5);
        }
        let db = Connection::open(&path).unwrap();
        assert_eq!(cursor(&db, "g", &c).unwrap(), 5);
        assert_eq!(cursor(&db, "g", &[8; 16]).unwrap(), 0);
    }

    #[test]
    fn void_and_expired_settle_for_good_anything_else_retries() {
        assert_eq!(settle(&Ok(Value::Null)), Settled::Card);
        assert_eq!(settle(&Err(Failure("approval_void"))), Settled::Void);
        assert_eq!(settle(&Err(Failure("expired"))), Settled::Void);
        for code in ["cannot_check", "unavailable", "busy", "stale_revision"] {
            assert_eq!(settle(&Err(Failure(code))), Settled::Retry, "{code}");
        }
    }
}
