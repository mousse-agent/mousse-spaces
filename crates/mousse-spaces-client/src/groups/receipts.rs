//! `groups.owner.access`: who may read a bot's receipts, from verified
//! native state (desktop `receipts/index.ts` `ReceiptAccess`). Draft, not
//! registered as an operation, not in `PERMISSION_METHODS`.
//!
//! The desktop reader pairs this with `groups.owner.receipts` (below),
//! written by `groups.owner.receipts.record`. Their owner-stream entry
//! format is open for architecture review; none is advertised yet.
//!
//! - `viewer` is the authenticated reader's stay, never input.
//! - `groupOwnerSince` and `botOwnerSince` are where the current
//!   memberships of the Group owner and the bot's owner started in the
//!   confirmed log ([`super::policy_source::tenures`]). The log does not
//!   record a bot's registration; a bot's owner can't change and departure
//!   ends the bot, so the owner's membership start is the earliest position
//!   their tenure as its owner can have. Unknown: `cannot_check`.
//! - `epoch` changes with the profile, device, reader, either tenure and
//!   either owner, so a cursor taken before any of them changed is refused.
use super::policy::{outward, state, token, Access, PolicySource, PolicyState};
use crate::{Failure, Result, INVALID};
use serde::Deserialize;
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

const CANNOT_CHECK: Failure = Failure("cannot_check");
const NOT_AVAILABLE: Failure = Failure("not_available");

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Query {
    profile_id: String,
    group_id: String,
    bot_id: String,
}

fn since(access: &Access, stay: &str) -> Result<u64> {
    access.since.get(stay).copied().ok_or(CANNOT_CHECK)
}

/// The desktop `ReceiptAccess` for one bot, or why not.
pub fn project(profile: &str, bot: &str, state: &PolicyState, access: &Access) -> Result<Json> {
    let viewer = access.reader.stay.as_str();
    if !state.current || state.group != access.group || !token(&access.device) {
        return Err(CANNOT_CHECK);
    }
    let me = state.members.iter().filter(|m| m.stay == viewer).count();
    if me != 1 {
        return Err(CANNOT_CHECK);
    }
    let found = state
        .bots
        .iter()
        .find(|b| b.id == bot)
        .ok_or(NOT_AVAILABLE)?;
    let owner = found.owner.as_deref();
    if owner != Some(viewer) && state.group_owner != viewer {
        return Err(NOT_AVAILABLE);
    }
    let viewer_since = since(access, viewer)?;
    let group_owner_since = since(access, &state.group_owner)?;
    let bot_owner_since = owner.map(|o| since(access, o)).transpose()?;
    let mut h = Sha256::new().chain_update(b"mousse receipt epoch v1");
    for part in [
        profile,
        &access.device,
        viewer,
        &state.group_owner,
        owner.unwrap_or(""),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    for n in [Some(viewer_since), Some(group_owner_since), bot_owner_since] {
        h.update(n.map_or([0xff; 9], |n| {
            let mut b = [0; 9];
            b[1..].copy_from_slice(&n.to_be_bytes());
            b
        }));
    }
    Ok(json!({
        "profileId": profile,
        "viewer": viewer,
        "epoch": hex::encode(h.finalize()),
        "state": state,
        "groupOwnerSince": group_owner_since,
        "botOwnerSince": bot_owner_since,
    }))
}

/// `groups.owner.access` (desktop `OwnerRuntime` call `access`).
pub async fn owner_access<S: PolicySource>(s: &mut S, input: &str) -> Result<Json> {
    let q: Query = crate::object(input)?;
    if ![&q.profile_id, &q.group_id, &q.bot_id]
        .iter()
        .all(|t| token(t))
    {
        return Err(INVALID);
    }
    outward(
        async {
            let (state, access) = state(s, &q.group_id).await?;
            project(&q.profile_id, &q.bot_id, &state, &access)
        }
        .await,
    )
}

// ——— The owner's receipts: written and read in the owner stream ———
//
// PENDING architecture review (entry format). A receipt is one entry of the
// owner's sealed stream [`STREAM`] in the Group, so it is stored by the
// server, sealed to the owner's own devices, and read back after a restart.
// Each is appended under an intent made of the Group and its opId: the same
// receipt again returns the first row; other content under that opId is
// `id_conflict`. The row's verified fields (owners, place, readers, asker,
// position, time) are filled in natively from verified state at write time,
// never taken from the caller ([`Context`]).

use super::requests::{Appended, OwnerStreams};
use serde::Serialize;

/// The owner stream's name for receipts.
pub const STREAM: &str = "receipts";
const ID_CONFLICT: Failure = Failure("id_conflict");
const STALE: Failure = Failure("stale_revision");
/// Desktop `receipts/index.ts`: abilities and results a receipt may name.
const ABILITIES: [&str; 8] = [
    "answer",
    "free_busy",
    "calendar_details",
    "create_event",
    "files",
    "project_status",
    "deploy",
    "private_answers",
];
const RESULTS: [&str; 5] = ["read", "done", "refused", "unknown", "sent_with_ok"];
/// The most bots a receipt names for older readers (`receipts-uncapped`).
pub const BOTS: usize = 3;
const LIMIT: Failure = Failure("limit");

/// Desktop `execute.ts` `AbilityReceipt`: content-free.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AbilityReceipt {
    pub group: String,
    pub request_id: String,
    pub step: String,
    pub asker: String,
    pub bot_ids: Vec<String>,
    pub audience_version: u64,
    pub rights_version: String,
    pub source_version: String,
    pub ability: String,
    pub result: String,
}

/// Desktop `VerifiedOwnerReceipt`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Row {
    pub id: String,
    pub at: u64,
    pub position: u64,
    pub bot_id: String,
    pub bot_owner: Option<String>,
    pub group_owner: String,
    pub place: String,
    pub readers: Vec<String>,
    pub visibility: String,
    pub asker_id: String,
    pub receipt: AbilityReceipt,
}

/// What verified state says when the receipt is written. Built by the
/// caller from the verified chain, the live policy state and the request
/// conversation; nothing here comes from the receipt itself.
#[derive(Clone, Debug)]
pub struct Context {
    /// This profile's handle for the Group.
    pub group: String,
    /// This member (the writer), by stay.
    pub me: String,
    /// The bots this profile runs in the Group now (revoked ones are gone).
    pub bots: Vec<String>,
    pub group_owner: String,
    /// False once the Group's owner changed (or authority is unknown).
    pub owner_unchanged: bool,
    /// The verified request: its ID, step IDs, asker and place.
    pub request: String,
    pub steps: Vec<String>,
    pub asker: String,
    pub place: String,
    /// The request conversation's live readers.
    pub readers: Vec<String>,
    /// This reader's live versions and the confirmed position they're at.
    pub rights_version: String,
    pub source_version: String,
    pub position: u64,
    pub now: u64,
    /// Every device of this member announces `receipts-uncapped`
    /// (`abilities`): only then may a receipt name more than [`BOTS`] bots.
    pub uncapped: bool,
}

/// The intent a receipt is appended under: one per Group and opId.
pub fn intent(group: &spaces_core::Id, op: &str) -> spaces_core::wire::Hash {
    Sha256::new()
        .chain_update(b"mousse owner receipt v1")
        .chain_update(group)
        .chain_update((op.len() as u64).to_be_bytes())
        .chain_update(op.as_bytes())
        .finalize()
        .into()
}

/// Check a receipt against verified state and make its row, or refuse:
/// another Group or request, a step not in the chain, a bot this profile no
/// longer runs (`not_available`), an owner change or versions that moved
/// (`cannot_check`), or more than [`BOTS`] bots before every device of this
/// member reads them (`limit`).
pub fn row(ctx: &Context, op: &str, r: &AbilityReceipt) -> Result<Row> {
    if !token(op) || op.len() > 128 {
        return Err(INVALID);
    }
    if !ctx.owner_unchanged {
        return Err(CANNOT_CHECK);
    }
    if r.group != ctx.group
        || r.request_id != ctx.request
        || !ctx.steps.contains(&r.step)
        || r.asker != ctx.asker
        || !ABILITIES.contains(&r.ability.as_str())
        || !RESULTS.contains(&r.result.as_str())
        || r.bot_ids.is_empty()
    {
        return Err(INVALID);
    }
    if r.bot_ids.len() > BOTS && !ctx.uncapped {
        return Err(LIMIT);
    }
    // The one bot of this profile's that the request was with.
    let mut mine = r.bot_ids.iter().filter(|b| ctx.bots.contains(b));
    let (Some(bot), None) = (mine.next(), mine.next()) else {
        return Err(NOT_AVAILABLE);
    };
    if r.rights_version != ctx.rights_version || r.source_version != ctx.source_version {
        return Err(CANNOT_CHECK);
    }
    let visibility = if ctx.readers.contains(&r.asker) {
        "conversation"
    } else {
        "owner_only"
    };
    let id = hex::encode(&Sha256::digest(op.as_bytes())[..16]);
    Ok(Row {
        id,
        at: ctx.now,
        position: ctx.position,
        bot_id: bot.clone(),
        bot_owner: Some(ctx.me.clone()),
        group_owner: ctx.group_owner.clone(),
        place: ctx.place.clone(),
        readers: ctx.readers.clone(),
        visibility: visibility.into(),
        asker_id: r.asker.clone(),
        receipt: r.clone(),
    })
}

/// The row already stored under `op`, if any: the same receipt gives it
/// back (a retry after a lost reply, even once the versions it was checked
/// at have moved); another receipt under that opId is `id_conflict`.
/// Reads only this member's own sealed stream.
pub async fn replay<S: OwnerStreams>(
    s: &mut S,
    group: &str,
    op: &str,
    receipt: &AbilityReceipt,
) -> Result<Option<Json>> {
    if !token(op) || op.len() > 128 {
        return Err(INVALID);
    }
    let (_, id) = s.actor(group).await?;
    let Some(raw) = s.lookup(group, &intent(&id, op)).await? else {
        return Ok(None);
    };
    let stored: Row = serde_json::from_slice(&raw).map_err(|_| CANNOT_CHECK)?;
    if stored.receipt != *receipt {
        return Err(ID_CONFLICT);
    }
    serde_json::to_value(&stored)
        .map(Some)
        .map_err(|_| CANNOT_CHECK)
}

/// Store a row under its opId's intent, once. The same receipt again (a
/// retry, here or on another device) gives the row first stored.
pub async fn write<S: OwnerStreams>(s: &mut S, group: &str, op: &str, row: Row) -> Result<Json> {
    let (_, id) = s.actor(group).await?;
    let intent = intent(&id, op);
    let first = |raw: &[u8]| -> Result<Json> {
        let stored: Row = serde_json::from_slice(raw).map_err(|_| CANNOT_CHECK)?;
        if stored.receipt != row.receipt || stored.bot_id != row.bot_id {
            return Err(ID_CONFLICT);
        }
        serde_json::to_value(&stored).map_err(|_| CANNOT_CHECK)
    };
    if let Some(raw) = s.lookup(group, &intent).await? {
        return first(&raw);
    }
    let (head, _) = s.load(group, STREAM).await?;
    let plain = serde_json::to_vec(&row).map_err(|_| CANNOT_CHECK)?;
    match s.append(group, STREAM, &head, &intent, &plain, false).await {
        Appended::Recorded => {
            let raw = s.lookup(group, &intent).await?.ok_or(CANNOT_CHECK)?;
            let out = first(&raw)?;
            s.changed(group);
            Ok(out)
        }
        Appended::Stale => Err(STALE),
        Appended::Conflict => match s.lookup(group, &intent).await? {
            Some(raw) => first(&raw),
            None => Err(ID_CONFLICT),
        },
        Appended::Limit => Err(Failure("limit")),
        Appended::Unconfirmed | Appended::Unknown => Err(crate::UNAVAILABLE),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ListReq {
    group_id: String,
    bot_id: String,
}

/// `groups.owner.receipts {groupId, botId}` → `{records: Row[]}`, newest
/// first, as the owner's stream holds them (desktop `ReceiptStore.records`;
/// the desktop applies who may see each).
pub async fn list<S: OwnerStreams>(s: &mut S, input: &str) -> Result<Json> {
    let q: ListReq = crate::object(input)?;
    if !token(&q.group_id) || !token(&q.bot_id) {
        return Err(INVALID);
    }
    let (_, raw) = s.load(&q.group_id, STREAM).await?;
    let mut rows = Vec::new();
    for r in raw {
        let row: Row = serde_json::from_slice(&r).map_err(|_| CANNOT_CHECK)?;
        if row.bot_id == q.bot_id && row.receipt.group == q.group_id {
            rows.push(row);
        }
    }
    rows.reverse();
    Ok(json!({ "records": rows }))
}

#[cfg(test)]
mod store_tests {
    use super::*;
    use crate::groups::requests::Actor;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// The server's copy of this member's owner stream: it outlives any one
    /// process's handle to it.
    type Server = Rc<RefCell<Vec<(spaces_core::wire::Hash, Vec<u8>)>>>;

    struct Io {
        server: Server,
    }

    fn head(n: usize) -> spaces_core::wire::Hash {
        let mut h = [3u8; 32];
        h[..8].copy_from_slice(&(n as u64).to_be_bytes());
        h
    }

    impl OwnerStreams for Io {
        async fn actor(&mut self, _: &str) -> Result<(Actor, spaces_core::Id)> {
            Ok((
                Actor {
                    member_id: "m1".into(),
                    stay: "m1".into(),
                },
                [1; 16],
            ))
        }
        async fn load(
            &mut self,
            _: &str,
            name: &str,
        ) -> Result<(spaces_core::wire::Hash, Vec<Vec<u8>>)> {
            assert_eq!(name, STREAM);
            let s = self.server.borrow();
            Ok((head(s.len()), s.iter().map(|(_, p)| p.clone()).collect()))
        }
        async fn lookup(
            &mut self,
            _: &str,
            intent: &spaces_core::wire::Hash,
        ) -> Result<Option<Vec<u8>>> {
            Ok(self
                .server
                .borrow()
                .iter()
                .find(|(i, _)| i == intent)
                .map(|(_, p)| p.clone()))
        }
        async fn append(
            &mut self,
            _: &str,
            _: &str,
            expected: &spaces_core::wire::Hash,
            intent: &spaces_core::wire::Hash,
            plain: &[u8],
            _: bool,
        ) -> Appended {
            let mut s = self.server.borrow_mut();
            if let Some((_, p)) = s.iter().find(|(i, _)| i == intent) {
                return if p == plain {
                    Appended::Recorded
                } else {
                    Appended::Conflict
                };
            }
            if *expected != head(s.len()) {
                return Appended::Stale;
            }
            s.push((*intent, plain.to_vec()));
            Appended::Recorded
        }
        fn changed(&mut self, _: &str) {}
    }

    fn ctx(now: u64) -> Context {
        Context {
            group: "g".into(),
            me: "m1".into(),
            bots: vec!["b1".into()],
            group_owner: "m0".into(),
            owner_unchanged: true,
            request: "r1".into(),
            steps: vec!["r1".into(), "s1".into()],
            asker: "m2".into(),
            place: "p1".into(),
            readers: vec!["m0".into(), "m1".into(), "m2".into()],
            rights_version: "rv".into(),
            source_version: "sv".into(),
            position: 7,
            now,
            uncapped: false,
        }
    }

    fn receipt(result: &str) -> AbilityReceipt {
        AbilityReceipt {
            group: "g".into(),
            request_id: "r1".into(),
            step: "s1".into(),
            asker: "m2".into(),
            bot_ids: vec!["b0".into(), "b1".into()],
            audience_version: 3,
            rights_version: "rv".into(),
            source_version: "sv".into(),
            ability: "create_event".into(),
            result: result.into(),
        }
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn a_receipt_survives_a_restart() {
        let server: Server = Rc::default();
        {
            let mut io = Io {
                server: server.clone(),
            };
            let r = row(&ctx(100), "op1", &receipt("done")).unwrap();
            run(write(&mut io, "g", "op1", r)).unwrap();
        } // The process ends; only the server's stream remains.
        let mut reopened = Io { server };
        let out = run(list(&mut reopened, r#"{"groupId":"g","botId":"b1"}"#)).unwrap();
        let rows = out["records"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["receipt"]["result"], "done");
        assert_eq!(rows[0]["botOwner"], "m1");
        assert_eq!(rows[0]["visibility"], "conversation");
        assert_eq!(rows[0]["position"], 7);
    }

    #[test]
    fn a_stored_receipt_replays_after_its_versions_moved() {
        let server: Server = Rc::default();
        let mut io = Io { server };
        assert_eq!(run(replay(&mut io, "g", "op1", &receipt("done"))), Ok(None));
        let r = row(&ctx(100), "op1", &receipt("done")).unwrap();
        let first = run(write(&mut io, "g", "op1", r)).unwrap();
        // The versions moved: a new check would refuse, the replay doesn't.
        let mut moved = ctx(200);
        moved.rights_version = "rv2".into();
        assert_eq!(
            row(&moved, "op2", &receipt("done")).err(),
            Some(CANNOT_CHECK)
        );
        assert_eq!(
            run(replay(&mut io, "g", "op1", &receipt("done"))),
            Ok(Some(first))
        );
        // Another receipt under that opId is a conflict, never a new row.
        assert_eq!(
            run(replay(&mut io, "g", "op1", &receipt("refused"))),
            Err(ID_CONFLICT)
        );
    }

    #[test]
    fn a_retry_with_the_same_op_id_gives_the_first_row() {
        let server: Server = Rc::default();
        let mut io = Io {
            server: server.clone(),
        };
        let first = run(write(
            &mut io,
            "g",
            "op1",
            row(&ctx(100), "op1", &receipt("done")).unwrap(),
        ))
        .unwrap();
        // Retried later (another time), the same receipt: the first row.
        let again = run(write(
            &mut io,
            "g",
            "op1",
            row(&ctx(200), "op1", &receipt("done")).unwrap(),
        ))
        .unwrap();
        assert_eq!(again, first);
        assert_eq!(server.borrow().len(), 1);
        // Other content under that opId is a conflict, nothing stored.
        let other = row(&ctx(300), "op1", &receipt("refused")).unwrap();
        assert_eq!(
            run(write(&mut io, "g", "op1", other)).err(),
            Some(ID_CONFLICT)
        );
        assert_eq!(server.borrow().len(), 1);
    }

    #[test]
    fn revocation_or_an_owner_change_refuses_the_receipt() {
        // The bot was removed from this profile: not available.
        let mut revoked = ctx(100);
        revoked.bots.clear();
        assert_eq!(
            row(&revoked, "op1", &receipt("done")).err(),
            Some(NOT_AVAILABLE)
        );
        // The Group's owner changed since: cannot check.
        let mut changed = ctx(100);
        changed.owner_unchanged = false;
        assert_eq!(
            row(&changed, "op1", &receipt("done")).err(),
            Some(CANNOT_CHECK)
        );
        // Rights moved since the receipt's fence: cannot check.
        let mut moved = ctx(100);
        moved.rights_version = "rv2".into();
        assert_eq!(
            row(&moved, "op1", &receipt("done")).err(),
            Some(CANNOT_CHECK)
        );
        // A step not in the verified chain, or another request.
        let mut r = receipt("done");
        r.step = "s9".into();
        assert_eq!(row(&ctx(100), "op1", &r).err(), Some(INVALID));
    }

    #[test]
    fn more_than_three_bots_wait_for_every_device() {
        let mut r = receipt("done");
        r.bot_ids = (0..40).map(|n| format!("b{n}")).collect();
        let mut c = ctx(100);
        let three = AbilityReceipt {
            bot_ids: r.bot_ids[..BOTS].to_vec(),
            ..r.clone()
        };
        assert_eq!(row(&c, "op1", &three).unwrap().bot_id, "b1");
        assert_eq!(row(&c, "op1", &r).err(), Some(LIMIT));
        c.uncapped = true;
        assert_eq!(row(&c, "op1", &r).unwrap().bot_id, "b1");
        // A device withdraws it, or one is added without it: `limit` again.
        c.uncapped = false;
        assert_eq!(row(&c, "op1", &r).err(), Some(LIMIT));
        c.uncapped = true;
        // Still one of this profile's bots, and at least one bot.
        c.bots = vec!["b99".into()];
        assert_eq!(row(&c, "op1", &r).err(), Some(NOT_AVAILABLE));
        r.bot_ids.clear();
        assert_eq!(row(&c, "op1", &r).err(), Some(INVALID));
    }

    #[test]
    fn an_asker_outside_the_readers_gets_an_owner_only_row() {
        let mut c = ctx(100);
        c.readers.retain(|r| r != "m2");
        let r = row(&c, "op1", &receipt("refused")).unwrap();
        assert_eq!(r.visibility, "owner_only");
    }
}
