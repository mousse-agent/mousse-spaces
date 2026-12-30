//! Direct asks delivered with the asking message (permissions plan §§5–8).
//!
//! When a private reply mentions bots, the asker's device seals the signed
//! [`Slip`] of each ask into that same reply's structured data
//! ([`encode`]), under the conversation's current key record: the readers
//! who see the words see the slips, and nobody else. The slip names only
//! IDs (Group, request, asker, bot, conversation, message, time), never the
//! words. The asker's own `requests` stream keeps the record and stays the
//! authority over its status; nothing here reads or writes it.
//!
//! The runner of an asked bot ([`verify`]) accepts a slip only when:
//! - it verifies under a device key the asker holds now (`private.devices`,
//!   each bound by its device's proof for this Group);
//! - the reply carrying it was written and signed by that member, with one
//!   of those keys, and not by a bot;
//! - it names this Group's stable ID, this conversation and this message;
//! - its bot is mentioned in the reply, is in the conversation and, for
//!   the slips this profile acts on, runs here;
//! - the asker read the epoch it was sealed in and still reads now;
//! - it has not expired ([`handoff::STEP_LIFETIME_MS`] after its time).
//!
//! A carried payload that fails any of this voids the reply for good: it
//! never raises a card, and nothing is imported. A slip is imported
//! ([`import`]) once per Group and request, before the scan's cursor moves;
//! the same slip again is a replay, another slip under that request is a
//! conflict and voids the reply. A direct ask is not a pass: it goes on the
//! ordinary mention and answer path, and never wakes a dispatch.
use super::handoff::STEP_LIFETIME_MS;
use crate::{Failure, Result};
use rusqlite::{params, Connection, OptionalExtension};
use spaces_core::{
    wire::{
        bytes, pack,
        requests::{self, Keys, Slip},
        text, Fields, Hash, Value,
    },
    Id, PublicKey,
};

/// The structured data's kind, so it is never taken for another payload.
const KIND: &str = "mousse-spaces-asks-v1";
/// The reply settles for good with no card.
pub(crate) const VOID: Failure = Failure("approval_void");
/// How far a slip's time may run ahead of its message's, for clock skew.
const SKEW_MS: u64 = 5 * 60 * 1000;

/// The structured data that carries the slips of one reply's asks.
pub(crate) fn encode(slips: &[Vec<u8>]) -> Vec<u8> {
    pack(vec![
        (1, text(KIND)),
        (2, Value::Array(slips.iter().map(|s| bytes(s)).collect())),
    ])
}

/// What a reply's structured data carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Carried {
    /// No asks payload (none, or another kind of payload).
    Nothing,
    Asks(Vec<Vec<u8>>),
    /// Says it carries asks but does not decode: never trusted.
    Malformed,
}

pub(crate) fn decode(data: Option<&[u8]>) -> Carried {
    let Some(data) = data else {
        return Carried::Nothing;
    };
    let Ok(mut f) = Fields::decode(data) else {
        return Carried::Nothing;
    };
    match f.text(1) {
        Ok(kind) if kind == KIND => {}
        _ => return Carried::Nothing,
    }
    let Ok(items) = f.array(2) else {
        return Carried::Malformed;
    };
    let mut slips = Vec::with_capacity(items.len());
    for item in items {
        let Value::Bytes(raw) = item else {
            return Carried::Malformed;
        };
        slips.push(raw);
    }
    // One slip per mentioned bot, and a reply may mention more than 32 in an
    // epoch every reader's device declared able to read it (S1): any number.
    if f.finish().is_err() || slips.is_empty() {
        return Carried::Malformed;
    }
    Carried::Asks(slips)
}

/// The reply a payload came in, and where it stands now.
pub(crate) struct Delivered<'a> {
    /// This Group's stable ID (never a profile-local handle).
    pub group: Id,
    pub conversation: Id,
    pub member: Id,
    pub author: PublicKey,
    pub message: Id,
    pub created: u64,
    /// The bot that wrote it, if a bot did.
    pub bot: Option<Id>,
    pub mentions: &'a [Id],
    /// The readers of the epoch it was sealed in, by its verified key record.
    pub sealed_readers: Option<&'a [Id]>,
    /// The conversation's readers and bots now.
    pub readers: &'a [Id],
    pub bots: &'a [Id],
    /// The bots this profile runs here.
    pub mine: &'a [Id],
    pub now: u64,
}

/// One verified ask to a bot this profile runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Received {
    pub request: Id,
    pub link: Hash,
    pub asker: Id,
    pub bot: Id,
    pub conversation: Id,
    pub message: Id,
    pub at: u64,
    pub slip: Vec<u8>,
}

/// The asker's device keys, as `private.devices` gave them now.
struct Devices<'a>(&'a [(Id, PublicKey)]);

impl Keys for Devices<'_> {
    fn person(&self, member: Id) -> Vec<PublicKey> {
        self.0
            .iter()
            .filter(|(m, _)| *m == member)
            .map(|(_, k)| *k)
            .collect()
    }
    fn bot(&self, _: Id) -> Option<PublicKey> {
        None
    }
}

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(VOID)
    }
}

/// Verify every slip a reply carries against the reply and `devices` (the
/// asker's current device keys). The asks to bots this profile runs, or
/// [`VOID`] when anything does not hold: the whole reply, never part of it.
pub(crate) fn verify(
    d: &Delivered<'_>,
    slips: &[Vec<u8>],
    devices: &[(Id, PublicKey)],
) -> Result<Vec<Received>> {
    ensure(d.bot.is_none())?;
    ensure(
        devices
            .iter()
            .any(|(m, k)| *m == d.member && *k == d.author),
    )?;
    ensure(d.sealed_readers.is_some_and(|r| r.contains(&d.member)))?;
    ensure(d.readers.contains(&d.member))?;
    let keys = Devices(devices);
    let mut asked: Vec<Id> = Vec::with_capacity(slips.len());
    let mut out = Vec::new();
    for raw in slips {
        let chain = requests::verify_chain(raw, &[], &keys).map_err(|_| VOID)?;
        let Slip {
            group,
            request,
            asker,
            bot,
            place,
            question,
            at,
        } = chain.slip;
        ensure(group == d.group && asker == d.member)?;
        ensure(place == d.conversation && question == d.message)?;
        ensure(d.mentions.contains(&bot) && d.bots.contains(&bot))?;
        ensure(!asked.contains(&bot))?;
        ensure(at <= d.created.saturating_add(SKEW_MS))?;
        let expires = at.checked_add(STEP_LIFETIME_MS).ok_or(VOID)?;
        if expires <= d.now {
            return Err(Failure("expired"));
        }
        asked.push(bot);
        if d.mine.contains(&bot) {
            out.push(Received {
                request,
                link: requests::link(raw),
                asker,
                bot,
                conversation: place,
                message: question,
                at,
                slip: raw.clone(),
            });
        }
    }
    // Every bot of this profile that the reply mentions has its slip.
    ensure(
        d.mentions
            .iter()
            .filter(|b| d.mine.contains(b))
            .all(|b| asked.contains(b)),
    )?;
    Ok(out)
}

const TABLE: &str = "CREATE TABLE IF NOT EXISTS group_asks_received (
    scope TEXT NOT NULL,
    request BLOB NOT NULL CHECK(length(request)=16),
    link BLOB NOT NULL CHECK(length(link)=32),
    asker BLOB NOT NULL CHECK(length(asker)=16),
    bot BLOB NOT NULL CHECK(length(bot)=16),
    conversation BLOB NOT NULL CHECK(length(conversation)=16),
    message BLOB NOT NULL CHECK(length(message)=16),
    at INTEGER NOT NULL CHECK(at>=0),
    slip BLOB NOT NULL,
    PRIMARY KEY(scope, request)
) STRICT;";

/// What an [`import`] came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Imported {
    /// At least one ask is new; the rest were there.
    New,
    /// Every ask was already imported, with the same slip.
    Replay,
}

/// Import a reply's verified asks in one transaction: all or nothing. A
/// request already imported under another slip is a conflict: [`VOID`],
/// nothing stored.
pub(crate) fn import(db: &Connection, scope: &str, asks: &[Received]) -> Result<Imported> {
    db.execute_batch(TABLE)?;
    let tx = db.unchecked_transaction()?;
    let mut new = false;
    for a in asks {
        let at = i64::try_from(a.at).map_err(|_| VOID)?;
        let known: Option<Hash> = tx
            .query_row(
                "SELECT link FROM group_asks_received WHERE scope=? AND request=?",
                params![scope, a.request],
                |r| r.get(0),
            )
            .optional()?;
        match known {
            Some(link) if link == a.link => {}
            Some(_) => return Err(VOID),
            None => {
                tx.execute(
                    "INSERT INTO group_asks_received
                     (scope,request,link,asker,bot,conversation,message,at,slip)
                     VALUES (?,?,?,?,?,?,?,?,?)",
                    params![
                        scope,
                        a.request,
                        a.link,
                        a.asker,
                        a.bot,
                        a.conversation,
                        a.message,
                        at,
                        a.slip
                    ],
                )?;
                new = true;
            }
        }
    }
    tx.commit()?;
    Ok(if new { Imported::New } else { Imported::Replay })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    const G: Id = [1; 16];
    const ASKER: Id = [3; 16];
    const PLACE: Id = [5; 16];
    const MESSAGE: Id = [6; 16];
    const NOW: u64 = 1_000_000;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }
    fn bot(n: u8) -> Id {
        [0x40 + n; 16]
    }
    fn request(n: u8) -> Id {
        [0x20 + n; 16]
    }

    fn slip_with(f: impl FnOnce(&mut Slip), signer: u8) -> Vec<u8> {
        let mut s = Slip {
            group: G,
            request: request(1),
            asker: ASKER,
            bot: bot(1),
            place: PLACE,
            question: MESSAGE,
            at: NOW - 10,
        };
        f(&mut s);
        s.signed_with(&key(signer)).unwrap()
    }
    fn slip() -> Vec<u8> {
        slip_with(|_| {}, 1)
    }

    struct Case {
        mentions: Vec<Id>,
        readers: Vec<Id>,
        sealed: Vec<Id>,
        bots: Vec<Id>,
        mine: Vec<Id>,
        member: Id,
        author: PublicKey,
        bot: Option<Id>,
        now: u64,
    }

    fn case() -> Case {
        Case {
            mentions: vec![bot(1)],
            readers: vec![ASKER, [9; 16]],
            sealed: vec![ASKER, [9; 16]],
            bots: vec![bot(1), bot(2)],
            mine: vec![bot(1)],
            member: ASKER,
            author: key(1).public_key(),
            bot: None,
            now: NOW,
        }
    }

    fn devices() -> Vec<(Id, PublicKey)> {
        vec![(ASKER, key(1).public_key()), ([9; 16], key(2).public_key())]
    }

    fn run(c: &Case, slips: &[Vec<u8>], devices: &[(Id, PublicKey)]) -> Result<Vec<Received>> {
        let d = Delivered {
            group: G,
            conversation: PLACE,
            member: c.member,
            author: c.author,
            message: MESSAGE,
            created: NOW - 5,
            bot: c.bot,
            mentions: &c.mentions,
            sealed_readers: Some(&c.sealed),
            readers: &c.readers,
            bots: &c.bots,
            mine: &c.mine,
            now: c.now,
        };
        verify(&d, slips, devices)
    }

    fn void(r: Result<Vec<Received>>) -> bool {
        matches!(r, Err(e) if e.code() == "approval_void")
    }

    #[test]
    fn the_payload_round_trips_and_other_data_is_not_taken_for_asks() {
        let slips = vec![slip(), slip_with(|s| s.bot = bot(2), 1)];
        assert_eq!(
            decode(Some(encode(&slips).as_slice())),
            Carried::Asks(slips)
        );
        assert_eq!(decode(None), Carried::Nothing);
        assert_eq!(decode(Some(br#"{"v":1}"#.as_slice())), Carried::Nothing);
        let bad = pack(vec![(1, text(KIND)), (2, Value::Array(vec![text("x")]))]);
        assert_eq!(decode(Some(bad.as_slice())), Carried::Malformed);
        assert_eq!(decode(Some(encode(&[]).as_slice())), Carried::Malformed);
        // A reply past 32 mentions carries a slip for each: all are taken.
        let wide_asks = vec![slip(); 33];
        assert_eq!(
            decode(Some(encode(&wide_asks).as_slice())),
            Carried::Asks(wide_asks)
        );
    }

    #[test]
    fn a_slip_from_the_asker_for_this_message_and_bot_is_received() {
        let got = run(&case(), &[slip()], &devices()).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].request, request(1));
        assert_eq!(got[0].bot, bot(1));
        assert_eq!(got[0].link, requests::link(&slip()));
        // A slip to another bot in the conversation verifies but is not ours.
        let mut c = case();
        c.mentions = vec![bot(1), bot(2)];
        let both = [slip(), slip_with(|s| s.bot = bot(2), 1)];
        assert_eq!(run(&c, &both, &devices()).unwrap().len(), 1);
    }

    #[test]
    fn a_revoked_device_voids_the_reply() {
        // The asker's device is no longer among their verified devices.
        let gone = vec![([9; 16], key(2).public_key())];
        assert!(void(run(&case(), &[slip()], &gone)));
        // Signed by someone else's device, though written by the asker.
        assert!(void(run(&case(), &[slip_with(|_| {}, 2)], &devices())));
    }

    #[test]
    fn a_reader_who_left_or_never_read_the_epoch_voids_the_reply() {
        let mut c = case();
        c.readers = vec![[9; 16]];
        assert!(void(run(&c, &[slip()], &devices())));
        let mut c = case();
        c.sealed = vec![[9; 16]];
        assert!(void(run(&c, &[slip()], &devices())));
    }

    #[test]
    fn a_removed_bot_is_never_asked_here() {
        // Not in the conversation any more.
        let mut c = case();
        c.bots = vec![bot(2)];
        assert!(void(run(&c, &[slip()], &devices())));
        // Not run here any more: verified, but nothing for this profile.
        let mut c = case();
        c.mine = vec![];
        assert_eq!(run(&c, &[slip()], &devices()).unwrap(), vec![]);
    }

    #[test]
    fn an_altered_or_misbound_slip_voids_the_reply() {
        let mut altered = slip();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert!(void(run(&case(), &[altered], &devices())));
        for wrong in [
            slip_with(|s| s.group = [7; 16], 1),
            slip_with(|s| s.place = [7; 16], 1),
            slip_with(|s| s.question = [7; 16], 1),
            slip_with(|s| s.asker = [9; 16], 2),
            slip_with(|s| s.bot = bot(3), 1),
            slip_with(|s| s.at = NOW + SKEW_MS, 1),
        ] {
            assert!(void(run(&case(), &[wrong], &devices())));
        }
        // Two slips for one bot, or a mentioned bot of ours with none.
        assert!(void(run(&case(), &[slip(), slip()], &devices())));
        let mut c = case();
        c.mentions = vec![bot(1), bot(2)];
        c.mine = vec![bot(1), bot(2)];
        assert!(void(run(&c, &[slip()], &devices())));
        // Written by a bot, not by the asker.
        let mut c = case();
        c.bot = Some(bot(2));
        assert!(void(run(&c, &[slip()], &devices())));
    }

    #[test]
    fn an_expired_slip_settles_as_expired() {
        let mut c = case();
        c.now = NOW + STEP_LIFETIME_MS;
        let r = run(&c, &[slip()], &devices());
        assert!(matches!(r, Err(e) if e.code() == "expired"));
    }

    fn received(link_from: &[u8]) -> Received {
        Received {
            request: request(1),
            link: requests::link(link_from),
            asker: ASKER,
            bot: bot(1),
            conversation: PLACE,
            message: MESSAGE,
            at: NOW,
            slip: link_from.to_vec(),
        }
    }

    #[test]
    fn an_ask_is_imported_once_across_a_restart_and_another_slip_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.sqlite");
        let first = received(&slip());
        {
            let db = Connection::open(&path).unwrap();
            assert_eq!(
                import(&db, "g", std::slice::from_ref(&first)).unwrap(),
                Imported::New
            );
            assert_eq!(
                import(&db, "g", std::slice::from_ref(&first)).unwrap(),
                Imported::Replay
            );
        }
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            import(&db, "g", std::slice::from_ref(&first)).unwrap(),
            Imported::Replay
        );
        // Another slip under the same request: a conflict, nothing stored.
        let other = received(&slip_with(|s| s.at = NOW - 20, 1));
        let fresh = Received {
            request: request(2),
            ..received(&slip_with(|s| s.request = request(2), 1))
        };
        assert!(matches!(
            import(&db, "g", &[fresh.clone(), other]),
            Err(e) if e.code() == "approval_void"
        ));
        let n: i64 = db
            .query_row("SELECT count(*) FROM group_asks_received", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        // Another Group's request of the same ID is its own.
        assert_eq!(import(&db, "h", &[first]).unwrap(), Imported::New);
        assert_eq!(import(&db, "g", &[fresh]).unwrap(), Imported::New);
    }
}
