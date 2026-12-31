#[cfg(test)]
mod account_tests;
mod live;
use crate::turns::{Turn, Turns, Work};
pub(crate) use live::Subscription;
use spaces_core::creator_pairing::Failed;
use spaces_core::{
    pass::{Expect, Mode, SpacePass},
    wire::{
        self, bytes, count,
        directory::{ChannelInfo, ChannelRoster, List, LISTED, ROSTER_PAGE},
        ensure, key, optional_id, pack, text, Action, Challenge, Fields, Frame, Login,
        PendingState, Proof,
        Value::*,
    },
    Id, PublicKey,
};
use spaces_store::{
    GroupLimits, Lookup, ManagedGrant, ManagedStore, RemoteSession, Service, SoftwareKey,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
/// The creator code of a server without a creator.
type Code = Option<Box<crate::pairing::Pairing>>;
/// Shared by every connection. A request for a Group needs that Group's turn.
pub(crate) struct Engine {
    pub backend: Backend,
    pub signing: SoftwareKey,
    /// Announces a deleted Group so its idle sockets close at once.
    pub closed: tokio::sync::broadcast::Sender<Id>,
    /// Tells the supervisor of a Group its owner just initialized.
    pub hooks: crate::hooks::Hooks,
    pub turns: Turns,
    pub work: Work,
    /// Echo `parts-v1` (Stage L) beside `files-v1`. On for every server;
    /// only tests turn it off, to act as a server from before it.
    pub parts: bool,
    /// Echo `unbounded-v1` (Stage W). On for every server; only tests turn it
    /// off, to act as a server from before it.
    pub unbounded: bool,
    /// Echo `guarded-send-v1`. On for every server; only tests turn it off,
    /// to act as a server from before it.
    pub guarded: bool,
    /// Echo `bot-limits-v1` and serve `bot.limits.read`. On for every
    /// server; only tests turn it off, to act as a server from before it.
    pub bot_limits: bool,
}
pub(crate) enum Backend {
    /// Self-hosted: a provisioned or paired creator key; never accepts a
    /// Space pass. `creator` is empty until a creator code is confirmed, and
    /// then never changes.
    Standalone {
        store: Service,
        creator: OnceLock<PublicKey>,
        pairing: Mutex<Code>,
        /// The Net checks behind account devices (`NetVerifier`).
        account: Box<dyn spaces_store::AccountVerifier>,
    },
    /// Hosted by Mousse Plus: every session needs a pass from a pinned issuer.
    Managed(Managed),
}
/// What the supervisor currently assigns this node for one Space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub epoch: u64,
    /// Unix milliseconds. No session outlives the lease.
    pub lease_until: u64,
    pub limits: GroupLimits,
    pub history_days: u64,
}

/// Live assignments, shared with the supervisor that renews or revokes them.
#[derive(Clone, Default)]
pub struct Assignments {
    map: Arc<Mutex<HashMap<Id, Assignment>>>,
    file: Arc<crate::live::FileState>,
    changed: Arc<tokio::sync::watch::Sender<u64>>,
}
fn assignment_narrowed(before: &HashMap<Id, Assignment>, after: &HashMap<Id, Assignment>) -> bool {
    before.iter().any(|(space, old)| {
        after.get(space).is_none_or(|new| {
            Assignment {
                lease_until: old.lease_until,
                ..*new
            } != *old
                || new.lease_until < old.lease_until
        })
    })
}
impl Assignments {
    /// Load the assignments file into this set. A refused file leaves it
    /// unchanged and counts as a rejection.
    pub fn load_file(&self, path: &std::path::Path) -> std::result::Result<(), wire::Invalid> {
        match Self::parse_with(path, &self.file) {
            Ok((next, sealed)) => {
                self.replace(next);
                self.file.accepted(sealed);
                Ok(())
            }
            Err(e) => {
                self.file.rejected();
                Err(e)
            }
        }
    }
    /// As [`Self::load_file`]. True when a Space was left out or its terms
    /// changed, not when leases were renewed or Spaces added.
    pub(crate) fn reload_file(
        &self,
        path: &std::path::Path,
    ) -> std::result::Result<bool, wire::Invalid> {
        let before = self.lock().clone();
        self.load_file(path)?;
        let now = self.lock();
        Ok(before.iter().any(|(space, old)| {
            now.get(space).is_none_or(|new| {
                let lease_until = old.lease_until;
                Assignment {
                    lease_until,
                    ..*new
                } != *old
            })
        }))
    }
    /// Subscribe to removals, term changes, or shortened leases. Pure lease
    /// extensions do not notify subscribers.
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }
    /// How many reloads were refused so far.
    pub fn rejections(&self) -> u64 {
        self.file.rejections()
    }
    pub fn set(&self, space: Id, assignment: Assignment) {
        let notify = {
            let mut map = self.lock();
            let prev = map.insert(space, assignment);
            prev.is_some_and(|old| {
                Assignment {
                    lease_until: old.lease_until,
                    ..assignment
                } != old
                    || assignment.lease_until < old.lease_until
            })
        };
        if notify {
            self.changed.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
    pub fn remove(&self, space: Id) {
        let removed = self.lock().remove(&space).is_some();
        if removed {
            self.changed.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
    /// Replace every assignment at once (Spaces left out are revoked).
    pub fn replace(&self, next: HashMap<Id, Assignment>) {
        let notify = {
            let mut map = self.lock();
            let notify = assignment_narrowed(&map, &next);
            *map = next;
            notify
        };
        if notify {
            self.changed.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
    /// Parse an assignments file (sealed, see `seal`, or the deprecated
    /// unsealed form), at most 1 MiB, one Space per line:
    /// `SPACE_ID EPOCH LEASE_UNTIL_MS POLICY_VERSION MEMBERS BYTES HISTORY_DAYS full|read_only`.
    pub fn parse_file(
        path: &std::path::Path,
    ) -> std::result::Result<HashMap<Id, Assignment>, wire::Invalid> {
        Ok(Self::parse_with(path, &Default::default())?.0)
    }
    #[allow(clippy::type_complexity)]
    fn parse_with(
        path: &std::path::Path,
        state: &crate::live::FileState,
    ) -> std::result::Result<(HashMap<Id, Assignment>, bool), wire::Invalid> {
        let (entries, sealed) =
            crate::live::read_entries(path, 1 << 20, crate::ASSIGNMENTS_FORMAT, state)?;
        let mut out = HashMap::new();
        for line in entries.iter().map(|l| l.trim()) {
            let f: Vec<&str> = line.split_ascii_whitespace().collect();
            let [space, epoch, until, version, people, bytes, days, mode] = f[..] else {
                return Err(wire::Invalid);
            };
            let n = |v: &str| v.parse::<u64>().map_err(|_| wire::Invalid);
            let mut id: Id = [0; 16];
            if space.bytes().any(|c| c.is_ascii_uppercase()) {
                return Err(wire::Invalid);
            }
            hex::decode_to_slice(space, &mut id).map_err(|_| wire::Invalid)?;
            let read_only = match mode {
                "full" => false,
                "read_only" => true,
                _ => return Err(wire::Invalid),
            };
            let a = Assignment {
                epoch: n(epoch)?,
                lease_until: n(until)?,
                limits: GroupLimits {
                    version: n(version)?,
                    max_people: n(people)?,
                    max_bytes: n(bytes)?,
                    read_only,
                },
                history_days: n(days)?,
            };
            if out.insert(id, a).is_some() {
                return Err(wire::Invalid);
            }
        }
        Ok((out, sealed))
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Id, Assignment>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// The assignment for `space` at `epoch`, if its lease is current.
    fn current(&self, space: Id, epoch: u64, now_ms: u64) -> Result<Assignment> {
        let a = self.lock().get(&space).copied().ok_or(wire::Invalid)?;
        ensure(a.epoch == epoch && now_ms < a.lease_until)?;
        Ok(a)
    }
}

/// The node's identity as named in the passes it accepts.
pub struct Managed {
    pub store: ManagedStore,
    /// Pinned issuer keys; the supervisor can rotate them while serving.
    pub issuers: crate::Issuers,
    /// Endpoints whose passes are refused, and whose sessions close.
    pub denials: crate::Denials,
    pub assignments: Assignments,
    pub node_id: [u8; 32],
    pub boot_id: Id,
}
impl Managed {
    /// Turn a verified pass into a store grant bound to the proving device.
    fn grant(
        &self,
        proof: &Proof,
        raw: &[u8],
        purpose: &str,
        now_ms: u64,
    ) -> Result<(SpacePass, ManagedGrant)> {
        let (pass, grant, _) = self.grant_until(proof, raw, purpose, now_ms)?;
        Ok((pass, grant))
    }

    /// [`Self::grant`], plus the session end in Unix milliseconds that its
    /// deadline was computed from.
    fn grant_until(
        &self,
        proof: &Proof,
        raw: &[u8],
        purpose: &str,
        now_ms: u64,
    ) -> Result<(SpacePass, ManagedGrant, u64)> {
        let group = proof.group().ok_or(wire::Invalid)?;
        let pass = SpacePass::open(raw, &self.issuers.current())?;
        ensure(!self.denials.denied(&pass.endpoint_ref, now_ms))?;
        ensure(pass.space_id == group)?;
        // A bot pass names the bot key that proved this login (spec key 19).
        ensure(purpose != "bot" || pass.bot_key_hash == Some(proof.actor().fingerprint()))?;
        let receipt = self.store.assignment(group)?.ok_or(wire::Invalid)?;
        let assigned = self.assignments.current(group, receipt.epoch, now_ms)?;
        let now = now_ms;
        pass.check(&Expect {
            node_id: &self.node_id,
            boot_id: &self.boot_id,
            epoch: receipt.epoch,
            purpose,
            device_key_hash: &proof.actor().fingerprint(),
            now,
        })?;
        let limits = GroupLimits {
            version: pass.policy_version,
            max_people: pass.limits.members,
            max_bytes: pass.limits.storage_bytes,
            read_only: pass.mode == Mode::ReadOnly,
        };
        // Newer policy is not applied yet; any difference fails closed.
        ensure(limits == assigned.limits && pass.limits.history_days == assigned.history_days)?;
        // Access ends at the earlier of pass expiry and lease end, never rounded up.
        let end = pass.expires.min(assigned.lease_until);
        let grant = ManagedGrant {
            receipt,
            limits,
            device: proof.actor(),
            deadline: Instant::now() + Duration::from_millis(end.saturating_sub(now)),
            person_ref: pass.person_ref,
            endpoint_ref: pass.endpoint_ref,
        };
        Ok((pass, grant, end))
    }
}
/// Effective deadline status of a managed session against the current assignments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EffectiveDeadline {
    None,
    Until(Instant),
    Expired,
    Denied,
}
/// A managed session's grant and the policy it was admitted under.
#[derive(Clone, Copy)]
pub(crate) struct Live {
    grant: ManagedGrant,
    /// Monotonic deadline computed from the admitting or renewed pass expiry alone.
    pass_deadline: Instant,
    history_days: u64,
    endpoint_ref: [u8; 32],
    /// The denial sequence when this session was admitted or last renewed.
    denial_seq: u64,
    /// The admitting pass's purpose and expiry (Unix milliseconds).
    purpose: &'static str,
    expires: u64,
}
impl Live {
    fn new(
        grant: ManagedGrant,
        pass: &SpacePass,
        denial_seq: u64,
        purpose: &'static str,
        now_ms: u64,
        now: Instant,
    ) -> Self {
        let pass_deadline = now + Duration::from_millis(pass.expires.saturating_sub(now_ms));
        Self {
            grant,
            pass_deadline,
            history_days: pass.limits.history_days,
            endpoint_ref: pass.endpoint_ref,
            denial_seq,
            purpose,
            expires: pass.expires,
        }
    }
    /// Compute the live grant following the current assignment's renewed lease,
    /// never extending past `pass_deadline` or the current `lease_until`.
    pub(crate) fn effective_grant(
        &self,
        assigned: &Assignment,
        now_ms: u64,
        now: Instant,
    ) -> ManagedGrant {
        let lease_deadline =
            now + Duration::from_millis(assigned.lease_until.saturating_sub(now_ms));
        let mut grant = self.grant;
        grant.deadline = self.pass_deadline.min(lease_deadline);
        grant
    }
    /// Apply a verified fresh pass. `end` is the session end (Unix ms) that
    /// `fresh.deadline` was computed from; the reply reports that same value.
    fn renew(
        &mut self,
        pass: &SpacePass,
        fresh: ManagedGrant,
        end: u64,
        current_deadline: Instant,
        now_ms: u64,
        now: Instant,
    ) -> Result<u64> {
        // Checked in the Group's turn: a reauth that arrived in time but
        // waited past the deadline never extends an expired session.
        ensure(now < current_deadline)?;
        // Same Space, device, purpose, endpoint, assignment and policy; a later expiry.
        ensure(
            pass.endpoint_ref == self.endpoint_ref
                && fresh.person_ref == self.grant.person_ref
                && fresh.receipt == self.grant.receipt
                && fresh.limits == self.grant.limits
                && pass.limits.history_days == self.history_days
                && pass.expires > self.expires,
        )?;
        self.grant.deadline = fresh.deadline;
        self.pass_deadline = now + Duration::from_millis(pass.expires.saturating_sub(now_ms));
        self.expires = pass.expires;
        Ok(end)
    }
}
/// Optional features declared by a client in `hello` field 3.
#[derive(Clone, Copy, Default)]
pub(crate) struct Features {
    /// The client accepts history pages and live streams after a retention floor.
    pub(crate) floor: bool,
    /// The client accepts optional signed message annotations on live `message` events.
    pub(crate) live_annotations: bool,
    /// The client accepts optional `addedAt` timestamps on `device.list` items.
    pub(crate) device_added_at: bool,
    /// The client pages `device.list` requests (cursor field 3, next field 4).
    pub(crate) device_request_pages: bool,
    /// The client reads paged visibility changes (`changed` field 9).
    pub(crate) watch_changes: bool,
    /// Mutual read-sync negotiation (`read.advance`, `maxRead`, `"read"` event).
    pub(crate) read_sync: bool,
    /// The client accepts inactive bot entries (`inactive` field 6) in `group.roster`.
    pub(crate) inactive_bots: bool,
    /// The client may send `reauth` frames on a subscribed socket.
    pub(crate) live_reauth: bool,
    /// Resumable watch negotiation (optional cursors, revision/read baselines,
    /// `reset_required`, and channel visibility diffs).
    pub(crate) watch_resume: bool,
    /// The client reads `allowed` (field 7) on bot mention rows.
    pub(crate) roles: bool,
    /// PENDING architecture review (D7): the client reads a bot's signed
    /// kind (roster bot key 7, `right.read` key 8).
    pub(crate) personal: bool,
    /// The client reads the `private` live event (`private-v0`).
    pub(crate) private: bool,
    /// The client reads the `reaction` live event (`reactions-v1`).
    pub(crate) reactions: bool,
    /// The client uses the account-device actions and logins.
    pub(crate) account_devices: bool,
    /// The client declared `unbounded-v1` and this server echoed it: it may
    /// send and is served the mentions extension (Stage W).
    pub(crate) unbounded: bool,
    /// Files (`files-v1`): `file.*` frames, `send` fields 3 and 4, and the
    /// file record on history and mention rows.
    pub(crate) files: bool,
    /// Long bodies (`parts-v1`, Stage L): `send` fields 6 and 7, `body.read`,
    /// and the body record on history (6), live (8) and mention (11) rows.
    /// Only with files, whose uploads carry the bytes.
    pub(crate) parts: bool,
    /// The client declared `long-names-v1`: it reads names past the old
    /// limits. Any other gets them [`spaces_core::shortened`].
    pub(crate) long_names: bool,
    /// The client declared `sealed-unbounded-v1` (S1): it reads device
    /// abilities on `private.devices` items and may send
    /// `private.abilities`. Also a device ability: connecting without it
    /// withdraws it.
    pub(crate) sealed_unbounded: bool,
    /// The client declared the device ability `sealed-long-v1` (S2).
    pub(crate) sealed_long: bool,
}

/// Keep the leading `rows` that fit `budget` bytes encoded, with room for
/// the page's other fields; at least one. Returns them and, when rows were
/// left out, the ID of the last one kept: the page's cursor.
pub(crate) fn fill(rows: Vec<(Id, wire::Value)>, budget: usize) -> (Vec<wire::Value>, Option<Id>) {
    let mut total = 64;
    let mut kept = Vec::with_capacity(rows.len());
    let mut last = None;
    for (id, row) in rows {
        let size = mousse_net_core::cbor::encode(&row).len();
        if !kept.is_empty() && total + size > budget {
            return (kept, last);
        }
        total += size;
        kept.push(row);
        last = Some(id);
    }
    (kept, None)
}

impl Features {
    /// The device abilities this connection declared in `hello`, sorted:
    /// any other the device declared before is withdrawn.
    pub(crate) fn abilities(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.sealed_long {
            out.push(wire::private::SEALED_LONG.to_owned());
        }
        if self.sealed_unbounded {
            out.push(wire::private::SEALED_UNBOUNDED.to_owned());
        }
        out
    }

    /// Shorten `name` for a client without `long-names-v1`.
    pub(crate) fn shown(&self, name: &mut String) {
        if !self.long_names {
            *name = spaces_core::shortened(name, spaces_core::MAX_LABEL_CHARS);
        }
    }

    /// The store's name rules for this client's writes: whole names with
    /// `long-names-v1`, otherwise within the old limits, keeping longer
    /// names it sends back shortened.
    pub(crate) fn name_rule(&self) -> spaces_store::NameRule {
        if self.long_names {
            spaces_store::NameRule::Whole
        } else {
            spaces_store::NameRule::Shortened
        }
    }

    /// For a `long-names-v1` client, fill `page` only as far as a reply
    /// limited to `frame` holds. Any other client reads only full pages, and
    /// its shortened names keep them within the old bound.
    pub(crate) fn fit<T>(&self, page: &mut wire::directory::Page<T>, frame: usize)
    where
        T: wire::directory::Item + Clone,
    {
        if self.long_names {
            // Room for the reply's framing, as `role.list` keeps.
            page.fit(frame - 1024);
        }
    }
}

pub(crate) enum State {
    New,
    /// A creator code exchange bound to this socket's local channel handle.
    Pairing(Id),
    /// Records the optional features declared by the client in `hello`.
    Challenged(Challenge, Features),
    Active {
        proof: Proof,
        grant: Option<Box<Live>>,
        channel_cursor: Option<(Id, u64)>,
        /// Optional features declared by the client in `hello`.
        features: Features,
        /// Member ID recorded after a `read.advance` for targeted wakeup.
        read_member: Option<Id>,
        /// The parts so far of a command too large for one frame.
        upload: Option<Upload>,
    },
    /// A verified account-device login whose list follows in `list.part`
    /// frames, until the hello challenge's expiry.
    Listing {
        proof: Proof,
        features: Features,
        list: Vec<u8>,
        expires: u64,
    },
    /// A device revoked by its own leave or Group deletion: status only.
    /// A hosted one keeps the pass it was admitted under.
    Departed(Proof, Option<Box<Live>>),
    Closed,
    /// A managed one-shot reply is pending; the socket closes after it. The
    /// endpoint and denial sequence keep the denial gate on that reply.
    Finished([u8; 32], u64),
}
impl State {
    /// The member ID of the last `read.advance` on this socket, for targeted wakeup.
    pub fn read_member(&self) -> Option<Id> {
        match self {
            State::Active { read_member, .. } => *read_member,
            _ => None,
        }
    }
    /// Whether this signed-in session negotiated `files-v1`.
    pub fn files(&self) -> bool {
        matches!(self, State::Active { features, .. } if features.files)
    }
    /// Whether this session negotiated `reauth` on subscribed sockets.
    pub fn live_reauth(&self) -> bool {
        match self {
            State::Active { features, .. } => features.live_reauth,
            _ => false,
        }
    }
    /// When a managed session's authority ends, following renewed leases on
    /// `assignments` while never exceeding the pass expiry.
    pub fn effective_deadline(&self, assignments: Option<&Assignments>) -> EffectiveDeadline {
        let g = match self {
            State::Active { grant: Some(g), .. } | State::Departed(_, Some(g)) => g,
            _ => return EffectiveDeadline::None,
        };
        let now = Instant::now();
        let Some(assignments) = assignments else {
            return if now < g.grant.deadline {
                EffectiveDeadline::Until(g.grant.deadline)
            } else {
                EffectiveDeadline::Expired
            };
        };
        let Some(now_ms) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
        else {
            return EffectiveDeadline::Expired;
        };
        let assigned = {
            let map = assignments.lock();
            map.get(&g.grant.receipt.space_id).copied()
        };
        let Some(assigned) = assigned else {
            return EffectiveDeadline::Denied;
        };
        if assigned.epoch != g.grant.receipt.epoch
            || assigned.limits != g.grant.limits
            || assigned.history_days != g.history_days
        {
            return EffectiveDeadline::Denied;
        }
        if now_ms >= assigned.lease_until || now >= g.pass_deadline {
            return EffectiveDeadline::Expired;
        }
        let effective = g.effective_grant(&assigned, now_ms, now).deadline;
        if now >= effective {
            EffectiveDeadline::Expired
        } else {
            EffectiveDeadline::Until(effective)
        }
    }
    /// The endpoint reference of a managed session's pass.
    pub fn endpoint(&self) -> Option<([u8; 32], u64)> {
        match self {
            State::Active { grant: Some(g), .. } | State::Departed(_, Some(g)) => {
                Some((g.endpoint_ref, g.denial_seq))
            }
            State::Finished(endpoint, seq) => Some((*endpoint, *seq)),
            _ => None,
        }
    }
    /// The Group whose deletion closes this socket, including a departed one.
    pub fn member_of(&self) -> Option<Id> {
        match self {
            State::Active { proof, .. } | State::Departed(proof, _) => proof.group(),
            _ => None,
        }
    }
}

/// A signed command arriving in parts. Nothing runs until all of it is here
/// and matches its digest; a lost socket drops it.
pub(crate) struct Upload {
    digest: [u8; 32],
    signed: Vec<u8>,
    /// The most it may hold: a command naming everyone the Group ever had.
    room: usize,
}
impl Upload {
    /// Add the part in `body`; returns the bytes held. A part at 0 starts over.
    fn add(
        slot: &mut Option<Self>,
        body: &[u8],
        room: impl FnOnce() -> Result<usize>,
    ) -> Result<u64> {
        let mut f = Fields::decode(body)?;
        let digest = f.fixed(1)?;
        let at = count(&mut f, 2)?;
        let part = f.bytes(3)?;
        f.finish()?;
        ensure((1..=wire::COMMAND_PART).contains(&part.len()))?;
        if at == 0 {
            *slot = Some(Self {
                digest,
                signed: Vec::new(),
                room: room()?,
            });
        }
        let held = slot
            .as_mut()
            .filter(|u| u.digest == digest && u.signed.len() as u64 == at)
            .ok_or(wire::Invalid)?;
        if held.signed.len() + part.len() > held.room {
            *slot = None;
            return Err(spaces_store::Error::from(spaces_core::Error::Limit).into());
        }
        held.signed.extend(part);
        Ok(held.signed.len() as u64)
    }

    /// The signed command of a `command` or `status`: in the frame itself, or
    /// the finished upload it names. An upload is used once.
    fn signed(slot: &mut Option<Self>, body: &[u8]) -> Result<Vec<u8>> {
        let mut f = Fields::decode(body)?;
        let signed = match f.optional(1) {
            Some(Bytes(signed)) => signed,
            Some(_) => return Err(wire::Invalid.into()),
            None => {
                let digest: [u8; 32] = f.fixed(2)?;
                let held = slot.take().ok_or(wire::Invalid)?;
                ensure(
                    held.digest == digest
                        && <sha2::Sha256 as sha2::Digest>::digest(&held.signed)[..] == digest,
                )?;
                held.signed
            }
        };
        f.finish()?;
        Ok(signed)
    }
}
/// The client's cursor, revision, or read mark is ahead of the server (e.g.
/// after a restore from backup); the caller must reset and start over.
#[derive(Debug)]
pub(crate) struct ResetRequired;
impl std::fmt::Display for ResetRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("reset_required")
    }
}
impl std::error::Error for ResetRequired {}

/// The client must update to read this Group.
#[derive(Debug)]
pub(crate) struct UpdateRequired;
impl std::fmt::Display for UpdateRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("update_required")
    }
}
impl std::error::Error for UpdateRequired {}

/// The message is gone: expired, deleted or never in that channel.
#[derive(Debug)]
pub(crate) struct Gone;
impl std::fmt::Display for Gone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("gone")
    }
}
impl std::error::Error for Gone {}

/// Encoded bytes of one `reactions` or `react` reply body, leaving room for
/// the frame around it.
const REACTION_PAGE: usize = wire::FRAME - 2048;

/// As many whole messages as fit `budget` bytes, in the order asked, then
/// the start of the next one by its rows, with where to go on. Each message
/// is read in one transaction; the client checks its version across pages.
pub(crate) fn reaction_page(
    session: &spaces_store::RemoteSession<'_>,
    read: &wire::reactions::Read,
    budget: usize,
    now: u64,
) -> Result<wire::reactions::Page> {
    use wire::reactions::{Entry, Page, EMOJI_BYTES, ENTRY_BYTES, PAGE_BYTES, ROW_BYTES};
    let mut used = PAGE_BYTES;
    let mut entries = Vec::new();
    for (i, &message) in read.messages.iter().enumerate() {
        let skip = if i == 0 { read.skip } else { 0 };
        let room = budget.saturating_sub(used + ENTRY_BYTES);
        if room < EMOJI_BYTES + ROW_BYTES {
            return Ok(Page {
                entries,
                next: Some((message, skip)),
            });
        }
        let take = u64::try_from(room / ROW_BYTES).unwrap_or(u64::MAX);
        let Some(page) = session.reaction_rows(read.channel, message, skip, take, now)? else {
            continue;
        };
        used += ENTRY_BYTES;
        let mut taken = 0;
        let mut last: Option<&str> = None;
        for (emoji, _) in &page.rows {
            let cost = ROW_BYTES + if last == Some(emoji) { 0 } else { EMOJI_BYTES };
            if used + cost > budget {
                break;
            }
            used += cost;
            last = Some(emoji);
            taken += 1;
        }
        let whole = taken == page.rows.len() && !page.more;
        // A later message with no row that fits starts the next page.
        if !whole && taken == 0 && skip == 0 {
            return Ok(Page {
                entries,
                next: Some((message, 0)),
            });
        }
        let mut rows = page.rows;
        rows.truncate(taken);
        entries.push(Entry {
            message,
            version: page.version,
            reactions: spaces_store::group_reaction_rows(rows),
        });
        if !whole {
            let given = skip + u64::try_from(taken).unwrap_or(u64::MAX);
            return Ok(Page {
                entries,
                next: Some((message, given)),
            });
        }
    }
    Ok(Page {
        entries,
        next: None,
    })
}

fn reaction_entry(r: spaces_store::Reactions) -> wire::reactions::Entry {
    wire::reactions::Entry {
        message: r.message,
        version: r.version,
        reactions: r.reactions,
    }
}

/// The frames served only to a session that declared `private-v0`.
fn private_kind(kind: &str) -> bool {
    kind.starts_with("private.") || matches!(kind, "bot.bind" | "bot.keys")
}

fn single(body: &[u8]) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    let value = f.bytes(1)?;
    f.finish()?;
    Ok(value)
}

// Never serialize the underlying SQLite, filesystem or parser error.
fn failure(
    error: Option<&spaces_store::Error>,
    established: bool,
    find: bool,
) -> (&'static str, u64) {
    use spaces_core::Error as Policy;
    use spaces_store::Error;
    match error {
        Some(Error::Policy(policy)) => (
            match policy {
                Policy::NameUnavailable => "name_unavailable",
                Policy::InvalidName => "invalid_name",
                Policy::Conflict => "id_conflict",
                Policy::Stale => "stale_revision",
                Policy::Limit => "limit",
                Policy::Denied => "access_denied",
            },
            0,
        ),
        // A private send under an old key epoch; nothing was stored.
        Some(Error::ReadersChanged) => ("readers_changed", 0),
        // Not released by the keeper to every reader; nothing was stored.
        Some(Error::Unconfirmed) => ("unconfirmed", 1),
        // Account devices answer each refusal by name; nothing was stored.
        Some(Error::Account(refusal)) => (refusal.code(), 0),
        // Files (`files-v1`): a request to fix, or an upload or message gone.
        Some(Error::Request) => ("invalid_request", 0),
        Some(Error::Gone) => ("gone", 0),
        // A device sealed to an epoch it no longer reads (sealed abilities).
        Some(Error::UpdateRequired) => ("update_required", 0),
        // Preserve policy outcomes such as a valid invite reaching capacity.
        // Storage conditions (including disk faults) are private until the
        // session is established so a fault cannot reveal whether a Group
        // exists. A lookup must never read a storage fault as proof of
        // absence.
        _ if !established && !find => ("access_denied", 0),
        Some(Error::Busy) => ("busy", 1),
        Some(Error::Storage(_) | Error::Io(_) | Error::Invalid | Error::Random) => {
            ("storage_unavailable", 1)
        }
        None => ("access_denied", 0),
    }
}

impl Backend {
    pub fn standalone(store: Service, creator: Option<PublicKey>) -> Self {
        Self::Standalone {
            store,
            creator: creator.map_or_else(OnceLock::new, OnceLock::from),
            pairing: Default::default(),
            account: Box::new(spaces_store::NetVerifier),
        }
    }
    /// Use `verifier` for account devices instead of `NetVerifier` (tests).
    #[cfg(test)]
    pub fn with_account_verifier(
        mut self,
        verifier: Box<dyn spaces_store::AccountVerifier>,
    ) -> Self {
        self.set_account_verifier(verifier);
        self
    }
    #[cfg(any(test, feature = "test-verifier"))]
    pub(crate) fn set_account_verifier(
        &mut self,
        verifier: Box<dyn spaces_store::AccountVerifier>,
    ) {
        if let Self::Standalone { account, .. } = self {
            *account = verifier;
        }
    }
    fn account(&self) -> Result<&dyn spaces_store::AccountVerifier> {
        match self {
            Self::Standalone { account, .. } => Ok(account.as_ref()),
            Self::Managed(_) => Err(wire::Invalid.into()),
        }
    }
    /// The creator code slot of a standalone server with no creator yet. The
    /// creator is only ever set while this is held.
    pub fn unclaimed(&self) -> Option<(MutexGuard<'_, Code>, &OnceLock<PublicKey>)> {
        let Self::Standalone {
            creator, pairing, ..
        } = self
        else {
            return None;
        };
        let slot = pairing.lock().unwrap_or_else(|e| e.into_inner());
        creator.get().is_none().then_some((slot, creator))
    }
}

impl Engine {
    /// Run `f` on a blocking thread. It goes on when the caller is gone.
    pub async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> std::result::Result<T, tokio::task::JoinError> {
        tokio::task::spawn_blocking(self.job(f)).await
    }

    /// As [`Self::run`], but `None` when no thread was free by `until`. Then
    /// `f` was dropped, with all it holds, and never runs. Once it started, its
    /// result is waited for.
    pub async fn run_by<T: Send + 'static>(
        self: &Arc<Self>,
        until: tokio::time::Instant,
        f: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> std::result::Result<Option<T>, tokio::task::JoinError> {
        // Whoever takes the job first decides: a thread, or the deadline.
        let job = Arc::new(Mutex::new(Some(self.job(f))));
        let take = |job: &Mutex<Option<_>>| job.lock().unwrap_or_else(|e| e.into_inner()).take();
        let waiting = job.clone();
        let mut done = tokio::task::spawn_blocking(move || {
            let job = take(&waiting);
            job.map(|job| job())
        });
        match tokio::time::timeout_at(until, &mut done).await {
            Ok(done) => done,
            Err(_) if take(&job).is_some() => Ok(None),
            Err(_) => done.await,
        }
    }

    fn job<T>(self: &Arc<Self>, f: impl FnOnce(&Self) -> T) -> impl FnOnce() -> T {
        let (engine, running) = (self.clone(), self.work.start());
        move || {
            let out = f(&engine);
            // The store is let go of before this counts as finished.
            drop(engine);
            drop(running);
            out
        }
    }

    /// Wait until `frame` may run. The turns are kept until its result is
    /// known. A frame that names no Group uses none, except the creator's.
    pub async fn turn(self: &Arc<Self>, state: &State, frame: &Frame) -> [Option<Turn>; 2] {
        if let Some(group) = frame.group {
            return [None, Some(self.turns.group(group).await)];
        }
        let Some((creator, op)) = creation(state, frame) else {
            return [None, None];
        };
        // One attempt at a time, so that the next one finds its Group.
        let attempt = self.turns.creation(op).await;
        let reserved = self
            .run(move |engine| match &engine.backend {
                Backend::Standalone { store, .. } => store.reserved(creator, op).ok().flatten(),
                Backend::Managed(_) => None,
            })
            .await;
        let group = match reserved {
            Ok(Some(group)) => Some(self.turns.group(group).await),
            _ => None,
        };
        [Some(attempt), group]
    }

    /// Free the slot when a socket leaves mid-exchange.
    pub fn abandon(&self, channel: Id) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |t| u64::try_from(t.as_millis()).unwrap_or(u64::MAX));
        if let Some(slot) = self
            .backend
            .unclaimed()
            .as_mut()
            .and_then(|(s, _)| s.as_mut())
        {
            slot.abandon(channel, now);
        }
    }

    pub fn respond(&self, state: &mut State, request: Frame) -> Frame {
        // Authentication consumes the challenge before consulting the Group.
        let established =
            matches!(&*state, State::Active { proof, .. } if proof.group() == request.group);
        let (kind, body) = match self.dispatch(state, &request) {
            Ok(response) => response,
            Err(err) => {
                let find = request.kind == "pending.find";
                // Every creator code failure looks the same to the peer.
                let (code, retry) = if request.kind.starts_with("pair.") {
                    ("pairing_failed", 0)
                } else if err.is::<UpdateRequired>() {
                    ("update_required", 0)
                } else if err.is::<ResetRequired>() {
                    ("reset_required", 0)
                } else if err.is::<Gone>() {
                    ("gone", 0)
                } else if err.is::<crate::private::InvalidRecord>() {
                    ("invalid_record", 0)
                } else {
                    failure(err.downcast_ref::<spaces_store::Error>(), established, find)
                };
                // A stale continuation can restart at page one on this socket.
                // So can a private send after the readers changed.
                let recoverable = (request.kind == "channel.list" && code == "stale_revision")
                    || (request.kind == "private.send" && code == "readers_changed")
                    // A reaction to a message that just expired.
                    || (request.kind == "react" && code == "gone");
                if !(established && recoverable) {
                    *state = State::Closed;
                }
                ("error", pack(vec![(1, text(code)), (2, Uint(retry))]))
            }
        };
        Frame {
            id: request.id,
            group: request.group,
            kind: kind.into(),
            body,
        }
    }

    fn dispatch(&self, state: &mut State, r: &Frame) -> Result<(&'static str, Vec<u8>)> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        match (r.kind.as_str(), &mut *state) {
            ("pair.hello", State::New) => {
                ensure(r.group.is_none())?;
                let (mut slot, _) = self.backend.unclaimed().ok_or(Failed)?;
                let slot = slot.as_mut().ok_or(Failed)?;
                let mut channel = [0; 16];
                getrandom::fill(&mut channel).map_err(|_| Failed)?;
                let body = slot.hello(channel, &r.body, now)?;
                *state = State::Pairing(channel);
                Ok(("challenge", body))
            }
            ("pair.begin", State::Pairing(channel)) => {
                ensure(r.group.is_none())?;
                let channel = *channel;
                let (mut slot, _) = self.backend.unclaimed().ok_or(Failed)?;
                let slot = slot.as_mut().ok_or(Failed)?;
                Ok(("ok", slot.begin(channel, &r.body, now)?))
            }
            ("pair.finish", State::Pairing(channel)) => {
                let channel = *channel;
                *state = State::Closed;
                ensure(r.group.is_none())?;
                let server = self.signing.public_key();
                let (mut pairing, creator) = self.backend.unclaimed().ok_or(Failed)?;
                let slot = pairing.as_mut().ok_or(Failed)?;
                let (key, claim) = slot.finish(channel, &r.body, now)?;
                ensure(key != server)?;
                creator.set(key).map_err(|_| Failed)?;
                *pairing = None;
                Ok(("ok", pack(vec![(1, bytes(&claim))])))
            }
            ("hello", State::New) => {
                ensure(r.group.is_none())?;
                let mut f = Fields::decode(&r.body)?;
                let client = f.fixed(1)?;
                ensure(f.array(2)? == [Uint(1)])?;
                // Optional feature names, as many as a `CONTROL` frame holds;
                // unknown ones are ignored.
                ensure(r.body.len() <= wire::CONTROL)?;
                let features = match f.optional(3) {
                    None => Features::default(),
                    Some(Array(names)) => Features {
                        floor: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_RETENTION_FLOOR)),
                        live_annotations: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_LIVE_ANNOTATIONS)),
                        device_added_at: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_DEVICE_ADDED_AT)),
                        device_request_pages: names.iter().any(
                            |n| matches!(n, Text(t) if t == wire::FEATURE_DEVICE_REQUEST_PAGES),
                        ),
                        watch_changes: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_WATCH_CHANGES)),
                        read_sync: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_READ_SYNC)),
                        inactive_bots: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_INACTIVE_BOTS)),
                        live_reauth: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_LIVE_REAUTH)),
                        watch_resume: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_WATCH_RESUME)),
                        roles: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_ROLES)),
                        personal: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_PERSONAL)),
                        private: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_PRIVATE)),
                        files: crate::files::offered()
                            && names
                                .iter()
                                .any(|n| matches!(n, Text(t) if t == wire::FEATURE_FILES)),
                        parts: self.parts
                            && crate::files::offered()
                            && names
                                .iter()
                                .any(|n| matches!(n, Text(t) if t == wire::FEATURE_FILES))
                            && names
                                .iter()
                                .any(|n| matches!(n, Text(t) if t == wire::FEATURE_PARTS)),
                        reactions: names.iter().any(
                            |n| matches!(n, Text(t) if t == wire::reactions::FEATURE_REACTIONS),
                        ),
                        account_devices: names.iter().any(
                            |n| matches!(n, Text(t) if t == wire::account::FEATURE_ACCOUNT_DEVICES),
                        ),
                        unbounded: self.unbounded
                            && names
                                .iter()
                                .any(|n| matches!(n, Text(t) if t == wire::FEATURE_UNBOUNDED)),
                        long_names: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::FEATURE_LONG_NAMES)),
                        sealed_unbounded: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::private::SEALED_UNBOUNDED)),
                        sealed_long: names
                            .iter()
                            .any(|n| matches!(n, Text(t) if t == wire::private::SEALED_LONG)),
                    },
                    _ => return Err(wire::Invalid.into()),
                };
                f.finish()?;
                let mut nonce = [0; 32];
                getrandom::fill(&mut nonce).map_err(|_| wire::Invalid)?;
                let c = Challenge {
                    client,
                    nonce,
                    expires: now + 60_000,
                };
                let mut echoed = vec![
                    Text(wire::FEATURE_READ_SYNC.into()),
                    Text(wire::FEATURE_LARGE_ROSTERS.into()),
                    Text(wire::FEATURE_LARGE_COMMANDS.into()),
                    Text(wire::FEATURE_ROLES.into()),
                    Text(wire::FEATURE_PERSONAL.into()),
                    Text(wire::FEATURE_UNREAD.into()),
                    Text(wire::FEATURE_HELLO_NAMES.into()),
                    // `reactions` and `react` are served to every session;
                    // the live event only to one that declared the feature.
                    Text(wire::reactions::FEATURE_REACTIONS.into()),
                ];
                if features.live_reauth {
                    echoed.push(Text(wire::FEATURE_LIVE_REAUTH.into()));
                }
                if features.watch_resume {
                    echoed.push(Text(wire::FEATURE_WATCH_RESUME.into()));
                }
                if features.device_request_pages {
                    echoed.push(Text(wire::FEATURE_DEVICE_REQUEST_PAGES.into()));
                }
                if features.watch_resume && features.watch_changes {
                    echoed.push(Text(wire::FEATURE_WATCH_CHANGES.into()));
                }
                // Offered by every server now: a Group whose owner chose
                // local authority uses them on this server alone, and a
                // keeper-named Group only through its open gate. Each request
                // is still decided for its own Group; a Group without a
                // verified genesis gets none of them.
                echoed.push(Text(wire::FEATURE_PRIVATE.into()));
                echoed.push(Text(wire::owner::FEATURE_OWNER_STREAM.into()));
                // Account devices: only to a client that declared them, on a
                // standalone server whose account checks are ready.
                if features.account_devices && self.backend.account().is_ok_and(|v| v.available()) {
                    echoed.push(Text(wire::account::FEATURE_ACCOUNT_DEVICES.into()));
                }
                if self.unbounded {
                    echoed.push(Text(wire::FEATURE_UNBOUNDED.into()));
                }
                // Files, only where the store can raise its format floor.
                if crate::files::offered() {
                    echoed.push(Text(wire::FEATURE_FILES.into()));
                    // Long bodies ride files' uploads (Stage L), so only with them.
                    if self.parts {
                        echoed.push(Text(wire::FEATURE_PARTS.into()));
                    }
                }
                // `role.list` reads in pages (no client declares it).
                echoed.push(Text(wire::FEATURE_ROLE_PAGES.into()));
                // `private.devices` reads in pages (no client declares it).
                echoed.push(Text(wire::FEATURE_PRIVATE_PAGES.into()));
                // `private.keys` is served (no client declares it).
                echoed.push(Text(wire::FEATURE_PRIVATE_KEYS.into()));
                // Longer names are sent to and taken from this client.
                if features.long_names {
                    echoed.push(Text(wire::FEATURE_LONG_NAMES.into()));
                }
                // Device abilities and epoch abilities records (S1, 8.1), to
                // a client that declared them: it reads and sends them here.
                if features.sealed_unbounded {
                    echoed.push(Text(wire::private::SEALED_UNBOUNDED.into()));
                }
                // Always: only a bot that opts in per request gets bots' mentions.
                echoed.push(Text(wire::FEATURE_BOT_ASKS.into()));
                // A `send` may name the revision it commits at.
                if self.guarded {
                    echoed.push(Text(wire::FEATURE_GUARDED_SEND.into()));
                }
                // `bot.limits.set` and `bot.limits.read` are served (no
                // client declares it).
                if self.bot_limits {
                    echoed.push(Text(wire::FEATURE_BOT_LIMITS.into()));
                }
                let body = pack(vec![
                    (1, Bytes(c.signed(&self.signing))),
                    (2, Array(echoed)),
                ]);
                *state = State::Challenged(c, features);
                Ok(("challenge", body))
            }
            (
                "auth" | "pending.status" | "pending.cancel" | "pending.find",
                State::Challenged(..),
            ) => {
                let State::Challenged(c, features) = std::mem::replace(state, State::Closed) else {
                    unreachable!()
                };
                let expires = c.expires;
                let proof = Proof::verify(r, c, now)?;
                ensure(proof.actor() != self.signing.public_key())?;
                // Longer names only from a client that reads them.
                if !features.long_names {
                    proof.login().within_name_limits()?;
                }
                // An account list too large for this frame follows in
                // `list.part` frames, before the login runs.
                if proof.login().list_digest().is_some() {
                    ensure(features.account_devices && self.backend.account().is_ok())?;
                    *state = State::Listing {
                        proof,
                        features,
                        list: Vec::new(),
                        expires,
                    };
                    return Ok(("ok", pack(vec![(1, text("list"))])));
                }
                self.admit(state, proof, features, now)
            }
            // The parts of an account list, in order; the last one runs the
            // login it belongs to, with the whole list.
            (
                "list.part",
                State::Listing {
                    proof,
                    list,
                    expires,
                    ..
                },
            ) if proof.group() == r.group => {
                ensure(now < *expires)?;
                let part = wire::account::ListPart::decode(&r.body)?;
                ensure(part.offset == u64::try_from(list.len())?)?;
                list.extend_from_slice(&part.bytes);
                if !part.last {
                    return Ok(("ok", pack(vec![(1, Uint(u64::try_from(list.len())?))])));
                }
                let State::Listing {
                    mut proof,
                    features,
                    list,
                    ..
                } = std::mem::replace(state, State::Closed)
                else {
                    unreachable!()
                };
                proof.attach_list(list)?;
                self.admit(state, proof, features, now)
            }
            ("status", State::Departed(proof, live)) if proof.group() == r.group => {
                self.departed_status(proof, live.as_deref(), &r.body, now)
            }
            // Renew a managed session in place with a fresh pass.
            (
                "reauth",
                State::Active {
                    proof,
                    grant: Some(live),
                    ..
                },
            ) if proof.group() == r.group => {
                let Backend::Managed(m) = &self.backend else {
                    return Err(wire::Invalid.into());
                };
                // Read before any check, so no denial slips between.
                let denial_seq = m.denials.seq();
                // A session whose endpoint was denied since admission never renews.
                ensure(!m.denials.denied_since(&live.endpoint_ref, live.denial_seq))?;
                let raw = single(&r.body)?;
                let (pass, fresh, end) = m.grant_until(proof, &raw, live.purpose, now)?;
                // A bot must still be registered and active (with a live runner
                // device) to renew, under the same checks as its requests.
                if live.purpose == "bot" {
                    m.store.bot(fresh)?.identity()?;
                }
                let now_inst = Instant::now();
                let assigned = m.assignments.current(
                    live.grant.receipt.space_id,
                    live.grant.receipt.epoch,
                    now,
                )?;
                let current_deadline = live.effective_grant(&assigned, now, now_inst).deadline;
                let end = live.renew(&pass, fresh, end, current_deadline, now, now_inst)?;
                // No denial up to that sequence names this endpoint: the
                // session now only needs to hear of later ones, so denial
                // history older than a pass lifetime is never needed.
                live.denial_seq = denial_seq;
                Ok(("ok", pack(vec![(1, Uint(end))])))
            }
            (
                kind,
                State::Active {
                    proof,
                    grant,
                    channel_cursor,
                    features,
                    read_member,
                    upload,
                },
            ) if proof.group() == r.group => {
                // Private frames, and the bot keys that rest on them, exist
                // only for a session that declared `private-v0`; any other
                // is refused as for a frame this server does not know.
                if !features.private && private_kind(kind) {
                    return Err(wire::Invalid.into());
                }
                // Account devices likewise, and only on a standalone server.
                if kind.starts_with("account.")
                    && (!features.account_devices || self.backend.account().is_err())
                {
                    return Err(wire::Invalid.into());
                }
                let session = match (&self.backend, grant.as_deref().copied()) {
                    (Backend::Managed(m), Some(live)) => {
                        ensure(!m.denials.denied_since(&live.endpoint_ref, live.denial_seq))?;
                        // The assignment can be revoked or moved mid-session.
                        let space = live.grant.receipt.space_id;
                        let a = m
                            .assignments
                            .current(space, live.grant.receipt.epoch, now)?;
                        // Any change to the policy (version, limits or
                        // historyDays) ends the session; the pass must be renewed.
                        ensure(
                            a.limits == live.grant.limits && a.history_days == live.history_days,
                        )?;
                        let grant = live.effective_grant(&a, now, Instant::now());
                        if live.purpose == "bot" && crate::approvals::KINDS.contains(&kind) {
                            let body = crate::approvals::handle_bot(
                                &m.store.bot(grant)?,
                                kind,
                                &r.body,
                                &self.signing,
                                now,
                            )?;
                            return Ok(("ok", body));
                        }
                        if live.purpose == "bot" {
                            let body =
                                crate::bot::respond(m.store.bot(grant)?, kind, r, now, features)?;
                            return Ok(("ok", body));
                        }
                        m.store.authorized(grant)?
                    }
                    (Backend::Standalone { store, .. }, None)
                        if matches!(proof.login(), Login::Bot)
                            && crate::approvals::KINDS.contains(&kind) =>
                    {
                        // An owner's personal bot publishing what its owner
                        // allowed: released as for the owner's own session.
                        let body = crate::approvals::handle_bot(
                            &store.bot(proof)?,
                            kind,
                            &r.body,
                            &self.signing,
                            now,
                        )?;
                        return Ok(("ok", body));
                    }
                    (Backend::Standalone { store, .. }, None)
                        if matches!(proof.login(), Login::Bot) =>
                    {
                        let body = crate::bot::respond(store.bot(proof)?, kind, r, now, features)?;
                        return Ok(("ok", body));
                    }
                    (Backend::Standalone { store, creator, .. }, None) => {
                        if !matches!(proof.login(), Login::Creator) {
                            store
                                .remote(proof)
                                .map_err(|e| standing(store, proof, *features, now, e))?
                        } else {
                            let signed = single(&r.body)?;
                            let creator = *creator.get().ok_or(wire::Invalid)?;
                            let created = match kind {
                                "command" => store.create_signed_as(
                                    proof,
                                    creator,
                                    &signed,
                                    now,
                                    features.name_rule(),
                                )?,
                                // A lookup never creates; absence is an empty reply.
                                "status" => match store.creation_status(proof, creator, &signed)? {
                                    Some(created) => created,
                                    None => return Ok(("ok", pack(vec![]))),
                                },
                                _ => return Err(wire::Invalid.into()),
                            };
                            return Ok((
                                "ok",
                                pack(vec![
                                    (1, bytes(&created.group)),
                                    (2, bytes(&created.owner)),
                                    (3, bytes(&created.general)),
                                    (4, Uint(1)),
                                ]),
                            ));
                        }
                    }
                    _ => return Err(wire::Invalid.into()),
                };
                // The one check before any private method: the Group has a
                // verified authority (its signed first entry, owner unchanged)
                // and its gate releases to this member now. Otherwise nothing
                // private is served, and nothing falls back to the channel.
                // The owner stream is offered only behind the same open gate;
                // the store itself admits only the owner's own devices.
                // Local authority for this Group, or the keeper gate.
                let mode = crate::local::mode(&session, &self.signing);
                let local = matches!(mode, crate::local::Mode::Local(_));
                if kind.starts_with("owner.") && !local && !crate::gate::enabled() {
                    return Err(spaces_store::Error::from(spaces_core::Error::Denied).into());
                }
                if kind.starts_with("private.") && !local {
                    let group = proof.group().ok_or(wire::Invalid)?;
                    let me = session.view()?.people.ok_or(wire::Invalid)?.me;
                    // First use configures and starts the Group's gate from its
                    // verified genesis, read through this session on standalone
                    // and managed servers alike.
                    crate::gate_config::ensure(&session, group);
                    crate::genesis::permit(&session, group, me, proof.actor().fingerprint())
                        .map_err(|_| spaces_store::Error::from(spaces_core::Error::Denied))?;
                }
                let body = match kind {
                    "channel.list" | "group.roster" => {
                        let (list, after, limit) = List::parse(kind, &r.body)?;
                        match list {
                            List::Channels => {
                                // Only the last continuation issued to this authenticated socket
                                // can be stale. Any other cursor must pass live visibility checks.
                                let mut page = match channel_cursor.take() {
                                    Some((id, revision)) if after == Some(id) => {
                                        session.resume_channel_list(id, limit, revision)?
                                    }
                                    _ => session.channel_list(after, limit)?,
                                };
                                if !features.read_sync {
                                    for item in &mut page.items {
                                        item.max_read = None;
                                    }
                                }
                                for item in &mut page.items {
                                    features.shown(&mut item.name);
                                }
                                features.fit(&mut page, wire::CONTROL);
                                *channel_cursor = page.next.map(|id| (id, page.revision));
                                page.encode()
                            }
                            List::Members => {
                                let mut page = session.members(after, limit)?;
                                for member in &mut page.items {
                                    features.shown(&mut member.name);
                                }
                                features.fit(&mut page, wire::FRAME);
                                page.encode()
                            }
                            List::Bots => {
                                let mut page = session.bots_with_inactive(
                                    after,
                                    limit,
                                    features.inactive_bots,
                                )?;
                                // An older client refuses a key it does not know.
                                if !features.personal {
                                    for bot in &mut page.items {
                                        bot.personal = false;
                                    }
                                }
                                for bot in &mut page.items {
                                    features.shown(&mut bot.name);
                                }
                                features.fit(&mut page, wire::FRAME);
                                page.encode()
                            }
                        }
                    }
                    "channel.info" => {
                        let (channel, lists) = ChannelInfo::target(&r.body)?;
                        let mut info = session.channel_info(channel, lists)?;
                        // An older client reads no longer list. Never cut it short.
                        if info.member_ids.len().max(info.bot_ids.len()) > LISTED {
                            return Err(UpdateRequired.into());
                        }
                        if !features.read_sync {
                            info.summary.max_read = None;
                        }
                        features.shown(&mut info.summary.name);
                        info.encode(lists)
                    }
                    "role.list" => match wire::roles::RolePage::parse_request(&r.body)? {
                        Some((after, limit)) => {
                            let take = limit as usize;
                            let (mut roles, revision) = session.roles_after(after, take + 1)?;
                            let more = roles.len() > take;
                            roles.truncate(take);
                            let next = roles.last().filter(|_| more).map(|r| r.id);
                            let rows = roles
                                .into_iter()
                                .map(|mut role| {
                                    // As the whole list does for this reader.
                                    if !features.personal {
                                        role.joined.clear();
                                    }
                                    if !features.long_names {
                                        role.name = spaces_core::shortened(
                                            &role.name,
                                            spaces_core::rights::MAX_ROLE_NAME,
                                        );
                                    }
                                    (role.id, wire::roles::encode_role(&role))
                                })
                                .collect();
                            let (rows, cut) = fill(rows, wire::FRAME - 1024);
                            let mut fields = vec![(1, Uint(revision)), (2, Array(rows))];
                            fields.extend(cut.or(next).map(|id| (3, bytes(&id))));
                            pack(fields)
                        }
                        None => {
                            let mut list = session.roles()?;
                            // An older client refuses key 4.
                            if !features.personal {
                                for role in &mut list.roles {
                                    role.joined.clear();
                                }
                            }
                            if !features.long_names {
                                for role in &mut list.roles {
                                    role.name = spaces_core::shortened(
                                        &role.name,
                                        spaces_core::rights::MAX_ROLE_NAME,
                                    );
                                }
                            }
                            let body = list.encode();
                            // Room for the reply's framing; a list too large for
                            // one frame is refused rather than cut short.
                            if body.len() > wire::FRAME - 1024 {
                                return Err(spaces_core::Error::Limit.into());
                            }
                            body
                        }
                    },
                    // Only the caller's own bots' limits, and only to a device.
                    wire::bot_limits::READ if self.bot_limits => {
                        Fields::decode(&r.body)?.finish()?;
                        let (version, limits) = session.bot_limits()?;
                        let body = wire::bot_limits::BotLimits { version, limits }.encode();
                        if body.len() > wire::FRAME - 1024 {
                            return Err(spaces_core::Error::Limit.into());
                        }
                        body
                    }
                    "right.read" => {
                        let bot = wire::roles::RightRead::target(&r.body)?;
                        let mut read = session.answer_right(bot)?;
                        read.personal &= features.personal;
                        if !read.personal {
                            read.personal_version = None;
                        }
                        let body = read.encode();
                        if body.len() > wire::FRAME - 1024 {
                            return Err(spaces_core::Error::Limit.into());
                        }
                        body
                    }
                    "private.list" => {
                        crate::private::list(&session, mode, proof.actor().fingerprint(), &r.body)?
                    }
                    "private.start" => {
                        let group = proof.group().ok_or(wire::Invalid)?;
                        crate::private::start(&session, mode, *features, group, &r.body)?
                    }
                    "private.send" => crate::private::send(&session, mode, &r.body)?,
                    "private.open" => crate::private::open(
                        &session,
                        mode,
                        *features,
                        proof.actor().fingerprint(),
                        &r.body,
                    )?,
                    "private.find" => {
                        crate::private::find(&session, mode, proof.actor().fingerprint(), &r.body)?
                    }
                    "private.add" => crate::private::add(&session, mode, &r.body)?,
                    "private.remove" => crate::private::remove(&session, mode, &r.body)?,
                    "private.rekey" => {
                        let group = proof.group().ok_or(wire::Invalid)?;
                        crate::private::rekey(&session, mode, *features, group, &r.body)?
                    }
                    "private.devices" => {
                        crate::private::devices(&session, mode, *features, &r.body)?
                    }
                    "private.advance" => {
                        ensure(features.sealed_unbounded)?;
                        crate::private::advance(&session, mode, &r.body)?
                    }
                    "private.keys" => crate::private::keys(
                        &session,
                        mode,
                        *features,
                        proof.actor().fingerprint(),
                        &r.body,
                    )?,
                    "private.abilities" => {
                        let group = proof.group().ok_or(wire::Invalid)?;
                        ensure(features.sealed_unbounded)?;
                        crate::private::declare(&session, mode, group, proof.actor(), &r.body)?
                    }
                    "bot.bind" => crate::private::bot_bind(&session, mode, &r.body)?,
                    "bot.keys" => crate::private::bot_keys(&session, mode, &r.body)?,
                    "private.enroll" => {
                        let group = proof.group().ok_or(wire::Invalid)?;
                        crate::private::enroll(&session, mode, group, proof.actor(), &r.body)?
                    }
                    // The keeper-confirmed log, relayed to current members
                    // only; the keeper calls block, as below.
                    kind if crate::log_relay::KINDS.contains(&kind) => {
                        let group = proof.group().ok_or(wire::Invalid)?;
                        crate::log_relay::handle(
                            &session,
                            group,
                            proof.actor().fingerprint(),
                            kind,
                            &r.body,
                        )?
                    }
                    // Runs on a blocking thread (`Engine::run`): the keeper
                    // calls block. Without an open gate an effect entry is
                    // answered unconfirmed and nothing is stored.
                    kind if crate::owner::KINDS.contains(&kind) => {
                        let group = proof.group().ok_or(wire::Invalid)?;
                        match mode {
                            crate::local::Mode::Local(signing) => crate::owner::handle(
                                &session,
                                kind,
                                &r.body,
                                Some(&mut crate::local::LocalAuthority { signing }),
                            )?,
                            crate::local::Mode::Keeper => {
                                let mut confirm = crate::gate::confirm_for(group);
                                crate::owner::handle(
                                    &session,
                                    kind,
                                    &r.body,
                                    confirm
                                        .as_mut()
                                        .map(|c| c as &mut dyn spaces_store::Confirm),
                                )?
                            }
                        }
                    }
                    // Without an open gate nothing is released: refused.
                    kind if crate::approvals::KINDS.contains(&kind) => {
                        if !local && !crate::gate::enabled() {
                            return Err(
                                spaces_store::Error::from(spaces_core::Error::Denied).into()
                            );
                        }
                        let group = proof.group().ok_or(wire::Invalid)?;
                        crate::private::releasing(mode, group, |releaser| {
                            crate::approvals::handle(&session, kind, &r.body, releaser, now)
                        })?
                    }
                    kind if crate::requests::KINDS.contains(&kind) => {
                        if !local && !crate::gate::enabled() {
                            return Err(
                                spaces_store::Error::from(spaces_core::Error::Denied).into()
                            );
                        }
                        crate::requests::handle(&session, kind, &r.body)?
                    }
                    "group.genesis" => crate::genesis::submit(
                        &session,
                        proof.actor(),
                        self.signing.public_key(),
                        &r.body,
                    )?,
                    "channel.roster" => {
                        let (channel, list, after, limit) = ChannelRoster::parse(&r.body)?;
                        session
                            .channel_roster(channel, list, after, limit)?
                            .encode()
                    }
                    wire::unread::KIND => {
                        let asked = wire::unread::parse(&r.body)?;
                        wire::unread::reply(&session.unread_counts(&asked)?)
                    }
                    "read.advance" => {
                        let mut f = Fields::decode(&r.body)?;
                        let channel = f.fixed(1)?;
                        let seq = count(&mut f, 2)?;
                        f.finish()?;
                        let (member_id, max_read) = session.advance_read(channel, seq)?;
                        *read_member = Some(member_id);
                        pack(vec![(1, Uint(max_read))])
                    }
                    "group.info" => {
                        Fields::decode(&r.body)?.finish()?;
                        let view = session.view()?;
                        let mut people = view.people.ok_or(wire::Invalid)?;
                        features.shown(&mut people.name);
                        let mut info = vec![
                            (1, Text(people.name)),
                            (2, Uint(view.revision)),
                            (3, Uint(session.retention_days()?)),
                            (4, Uint(u64::from(people.members_can_add_channels))),
                            (5, Uint(u64::from(people.members_can_invite))),
                        ];
                        info.extend(crate::genesis::info_field(&session)?);
                        // Field 7 (pending review): the store revision the
                        // owner's term began at, for agreements to bind to.
                        info.push((7, Uint(session.owner_term()?)));
                        pack(info)
                    }
                    "command.part" => {
                        let room = || {
                            // An ID takes 17 bytes, besides all else a small command holds.
                            let ids = usize::try_from(session.principals()?)?;
                            Ok(ids.saturating_mul(17).saturating_add(wire::CONTROL))
                        };
                        let held = Upload::add(upload, &r.body, room)?;
                        pack(vec![(1, Uint(held))])
                    }
                    "command" | "status" => {
                        let signed = Upload::signed(upload, &r.body)?;
                        // A server from before bot limits cannot read a set:
                        // its store refuses the record as unverifiable.
                        if !self.bot_limits {
                            let me = session.view()?.people.ok_or(wire::Invalid)?.me;
                            let read = wire::Mutation::verify_record(
                                &signed,
                                proof.actor(),
                                proof.group(),
                                Some(me),
                            );
                            if let Ok((m, _)) = read {
                                if matches!(m.action, Action::SetBotLimits { .. }) {
                                    let denied = spaces_core::Error::Denied;
                                    return Err(spaces_store::Error::from(denied).into());
                                }
                            }
                        }
                        // A writer sent names shortened keeps longer ones it sends back.
                        let names = features.name_rule();
                        let (receipt, action) = if kind == "status" {
                            session.command_status_as(&signed, names)?
                        } else {
                            session.apply_signed_as(&signed, now, names)?
                        };
                        // The store forgot the member's private state as it
                        // applied the removal; the gate refuses them too
                        // until the keeper's head carries it, so nothing
                        // private is released or confirmed for them meanwhile.
                        if let Action::RemoveMember(member) = &action {
                            crate::gate::removal_pending(receipt.group, *member);
                        }
                        // Device changes go to the keeper the same way: a
                        // revoked device is refused at once, an admitted one
                        // only once the keeper's head carries it.
                        match &action {
                            Action::Revoke { device, .. } => {
                                // The device's own member and key, from the row
                                // the revocation just marked. Not found: the
                                // revocation changed nothing the gate serves.
                                if let Some((member, key)) = session.device_key(*device)? {
                                    crate::gate::device_pending(
                                        receipt.group,
                                        member,
                                        key.fingerprint(),
                                        false,
                                    );
                                }
                            }
                            Action::ApproveDevice { applicant, .. } => {
                                let me = session.view()?.people.ok_or(wire::Invalid)?.me;
                                crate::gate::device_pending(
                                    receipt.group,
                                    me,
                                    applicant.fingerprint(),
                                    true,
                                );
                            }
                            _ => {}
                        }
                        if matches!(action, Action::DeleteGroup) {
                            let _ = self.closed.send(receipt.group);
                            match &self.backend {
                                Backend::Standalone { store, .. } => store.close(receipt.group),
                                Backend::Managed(m) => m.store.close(receipt.group),
                            }
                        }
                        let rev = Uint(receipt.revision);
                        match action {
                            Action::Invite(t) => {
                                pack(vec![(1, bytes(&receipt.id)), (2, Uint(t)), (3, rev)])
                            }
                            Action::Mute { muted, .. } => pack(vec![(1, Uint(u64::from(muted)))]),
                            Action::ApproveDevice { .. }
                            | Action::Private(_)
                            | Action::CreateChannel(_)
                            | Action::UpdateChannel(..)
                            | Action::RegisterBot { .. }
                            | Action::RegisterPersonalBot { .. } => {
                                pack(vec![(1, rev), (2, bytes(&receipt.id))])
                            }
                            _ => pack(vec![(1, rev)]),
                        }
                    }
                    "account.register" => {
                        let request = wire::account::Register::decode(&r.body)?;
                        session.register_account_device(&request)?;
                        pack(vec![])
                    }
                    "account.ticket" => {
                        let request = wire::account::Issue::decode(&r.body)?;
                        session.issue_device_ticket(&request, now)?;
                        pack(vec![])
                    }
                    "account.refresh" => {
                        let request = wire::account::Refresh::decode(&r.body)?;
                        // A list too large for this frame goes by `account.open`.
                        ensure(request.list_digest.is_none())?;
                        session.refresh_account_device(
                            self.backend.account()?,
                            &request.list,
                            &request.chain,
                            now,
                        )?;
                        match session.account_fresh_until()? {
                            Some(until) => pack(vec![(1, Uint(until))]),
                            None => pack(vec![]),
                        }
                    }
                    "account.remove" => {
                        let request = wire::account::Remove::decode(&r.body)?;
                        // The gate refuses the revoked device at once, as for
                        // `RevokeDevice`.
                        let revoked = session.remove_account_device(request.tag)?;
                        if let Some(device) = revoked {
                            if let Some((member, key)) = session.device_key(device)? {
                                crate::gate::device_pending(
                                    r.group.ok_or(wire::Invalid)?,
                                    member,
                                    key.fingerprint(),
                                    false,
                                );
                            }
                        }
                        // Field 1: the device this call revoked, if any.
                        match revoked {
                            Some(device) => pack(vec![(1, bytes(&device))]),
                            None => pack(vec![]),
                        }
                    }
                    "device.list" => {
                        let mut f = Fields::decode(&r.body)?;
                        let after = optional_id(&mut f, 1)?;
                        let revoked = match f.optional(2) {
                            None | Some(Uint(0)) => false,
                            Some(Uint(1)) => true,
                            _ => return Err(wire::Invalid.into()),
                        };
                        // Paged requests only for a client that asked for them.
                        let requests = if features.device_request_pages {
                            Some(optional_id(&mut f, 3)?)
                        } else {
                            None
                        };
                        f.finish()?;
                        let list = session.devices_with(now, after, revoked, requests)?;
                        let devices = list
                            .devices
                            .into_iter()
                            .map(|d| {
                                let mut row = vec![
                                    (1, bytes(&d.id)),
                                    (2, Uint(u64::from(d.revoked))),
                                    (3, Uint(u64::from(d.current))),
                                ];
                                if features.device_added_at {
                                    if let Some(added_at) = d.added_at {
                                        row.push((4, Uint(added_at)));
                                    }
                                }
                                Map(row)
                            })
                            .collect();
                        let requests = list
                            .requests
                            .into_iter()
                            .map(|q| {
                                Map(vec![
                                    (1, bytes(&q.id)),
                                    (2, key(q.applicant)),
                                    (3, Uint(q.expires)),
                                ])
                            })
                            .collect();
                        let mut out = vec![(1, Array(devices)), (2, Array(requests))];
                        if let Some(next) = list.next {
                            out.push((3, bytes(&next)));
                        }
                        if let Some(next) = list.requests_next {
                            out.push((4, bytes(&next)));
                        }
                        pack(out)
                    }
                    "bot.pending" => {
                        let mut f = Fields::decode(&r.body)?;
                        let after = optional_id(&mut f, 1)?;
                        let paged = f.optional(2);
                        f.finish()?;
                        let limit = match paged {
                            None if after.is_none() => None,
                            Some(Uint(n)) if (1..=ROSTER_PAGE).contains(&n) => Some(n as usize),
                            _ => return Err(wire::Invalid.into()),
                        };
                        // An older client reads one bounded reply. Never cut it short.
                        let take = limit.unwrap_or(LISTED);
                        let (mut pending, revision) =
                            session.pending_bots_after(after, take + 1)?;
                        let more = pending.len() > take;
                        if more && limit.is_none() {
                            return Err(UpdateRequired.into());
                        }
                        pending.truncate(take);
                        let next = pending.last().filter(|_| more).map(|b| b.id);
                        let rows = pending
                            .into_iter()
                            .map(|mut b| {
                                features.shown(&mut b.name);
                                let row = Map(vec![
                                    (1, bytes(&b.id)),
                                    (2, Text(b.name)),
                                    (3, bytes(&b.owner)),
                                ]);
                                (b.id, row)
                            })
                            .collect();
                        // A paged reader reads a page that ends early at its
                        // cursor; an older one gets the whole list or none.
                        let (rows, cut) = fill(rows, wire::FRAME - 1024);
                        if cut.is_some() && limit.is_none() {
                            return Err(UpdateRequired.into());
                        }
                        let next = cut.or(next);
                        let mut fields = vec![(1, Array(rows))];
                        fields.extend(next.map(|id: Id| (2, bytes(&id))));
                        fields.extend(limit.map(|_| (3, Uint(revision))));
                        pack(fields)
                    }
                    "pending.list" => {
                        let mut f = Fields::decode(&r.body)?;
                        let after = optional_id(&mut f, 1)?;
                        let limit = count(&mut f, 2)?;
                        f.finish()?;
                        let pending = session.pending(now, after, limit)?;
                        let mut result = Vec::new();
                        if let Some(last) = pending.last() {
                            result.push((2, bytes(&last.id)))
                        }
                        let rows = pending
                            .into_iter()
                            .map(|mut p| {
                                features.shown(&mut p.display);
                                Map(vec![
                                    (1, bytes(&p.id)),
                                    (2, text("join")),
                                    (3, Text(p.display)),
                                    (4, key(p.applicant)),
                                    (6, Uint(p.expires)),
                                ])
                            })
                            .collect();
                        result.push((1, Array(rows)));
                        pack(result)
                    }
                    "send" => {
                        let (signed, meta, extension, files, body, expected) =
                            crate::bot::send_body(&r.body, features.unbounded, features.parts)?;
                        // Only a connection that negotiated files sends them.
                        if files.is_some() && !features.files {
                            return Err(spaces_store::Error::Request.into());
                        }
                        // The format bound, and the only `limit` for files.
                        if files
                            .as_ref()
                            .is_some_and(|(r, _)| r.len() > wire::files::RECORD)
                        {
                            let limit = spaces_core::Error::Limit;
                            return Err(spaces_store::Error::from(limit).into());
                        }
                        let ack = session.send_guarded(
                            &signed,
                            meta.as_deref(),
                            extension.as_deref(),
                            files.as_ref().map(|(r, u)| (r.as_slice(), u.as_slice())),
                            body.as_ref()
                                .map(|(record, upload)| (record.as_slice(), *upload)),
                            expected,
                            now,
                        )?;
                        pack(vec![
                            (1, bytes(&ack.id)),
                            (2, Uint(ack.seq)),
                            (3, Uint(ack.seq)),
                            (4, Uint(ack.committed)),
                        ])
                    }
                    "reactions" => {
                        let read = wire::reactions::Read::decode(&r.body)?;
                        reaction_page(&session, &read, REACTION_PAGE, now)?.encode()
                    }
                    "react" => {
                        let react = wire::reactions::React::decode(&r.body)?;
                        let found = session.react(
                            react.channel,
                            react.message,
                            react.emoji.as_deref(),
                            now,
                        )?;
                        let entry = reaction_entry(found.ok_or(Gone)?);
                        let body = entry.encode();
                        // Too many people for one frame: the client reads
                        // them by `reactions`, which pages.
                        if body.len() > REACTION_PAGE {
                            entry.encode_react(true)
                        } else {
                            body
                        }
                    }
                    "body.read" if features.parts => {
                        crate::body::read(&r.body, |c, m, o| Ok(session.body_read(c, m, o, now)?))?
                    }
                    "body.read" => return Err(spaces_store::Error::Request.into()),
                    "file.begin" | "file.part" | "file.read" if features.files => {
                        crate::files::respond(&session, kind, &r.body, now)?
                    }
                    "file.begin" | "file.part" | "file.read" => {
                        return Err(spaces_store::Error::Request.into())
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
                        page.rows = crate::bot::fit(page.rows, |r| {
                            crate::bot::entry_size(
                                r,
                                features.unbounded,
                                features.files,
                                features.parts,
                            )
                        });
                        // A client that cannot read a page with a retention gap
                        // gets a clear error, never a page it rejects.
                        if page.floor > 0 && !features.floor {
                            return Err(UpdateRequired.into());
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
                            .map(|r| {
                                crate::bot::history_row(
                                    r,
                                    features.unbounded,
                                    features.files,
                                    features.parts,
                                )
                            })
                            .collect();
                        result.push((1, Array(rows)));
                        pack(result)
                    }
                    _ => return Err(wire::Invalid.into()),
                };
                Ok(("ok", body))
            }
            _ => Err(wire::Invalid.into()),
        }
    }
}

/// The creator and operation ID of a signed create, or a question about one.
impl Engine {
    /// Run a verified login on a standalone or managed server.
    fn admit(
        &self,
        state: &mut State,
        proof: Proof,
        features: Features,
        now: u64,
    ) -> Result<(&'static str, Vec<u8>)> {
        let (store, creator) = match &self.backend {
            Backend::Managed(m) => {
                let (body, grant) = managed_auth(m, &proof, features, now)?;
                if let (Login::Initialize { .. }, Some(space)) = (proof.login(), proof.group()) {
                    self.hooks.changed(space);
                }
                let kind = match proof.login() {
                    Login::ManagedJoin { .. } => "pending",
                    _ => "ok",
                };
                *state = match grant {
                    Admitted::Session(grant) => State::Active {
                        proof,
                        grant: Some(grant),
                        channel_cursor: None,
                        features,
                        read_member: None,
                        upload: None,
                    },
                    Admitted::Once(endpoint, seq) => State::Finished(endpoint, seq),
                    Admitted::Departed(live) => State::Departed(proof, Some(live)),
                };
                return Ok((kind, body));
            }
            Backend::Standalone { store, creator, .. } => (store, creator.get().copied()),
        };
        let body = match proof.login() {
            // A standalone server never accepts a hosted pass.
            Login::ManagedOpen { .. }
            | Login::ManagedBot { .. }
            | Login::Initialize { .. }
            | Login::ManagedJoin { .. }
            | Login::ManagedPending { .. } => return Err(wire::Invalid.into()),
            Login::Creator => {
                ensure(Some(proof.actor()) == creator)?;
                pack(vec![(7, text("creator"))])
            }
            Login::Join { .. } => {
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                let p = store.request_join(&proof, now)?;
                return Ok((
                    "pending",
                    pack(vec![(1, bytes(&p.id)), (2, Uint(p.expires))]),
                ));
            }
            Login::AddDevice { .. } => {
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                let request = store.request_device(&proof, now)?;
                // The new key gets no session until another device approves it.
                return Ok((
                    "ok",
                    pack(vec![(1, bytes(&request.id)), (2, Uint(request.expires))]),
                ));
            }
            Login::PendingStatus(id) | Login::PendingCancel(id) => {
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                let outcome = match store.pending_request(&proof, now)? {
                    PendingState::Pending => "pending",
                    PendingState::Closed => "closed",
                    PendingState::Approved => "approved",
                };
                // Consume the challenge and close without a member session.
                return Ok(("ok", pack(vec![(1, bytes(id)), (2, text(outcome))])));
            }
            Login::PendingFind(_) => {
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                // An explicit answer: only "none" proves there is no request.
                let body = match store.find_pending(&proof, now)? {
                    Lookup::None => pack(vec![(2, text("none"))]),
                    Lookup::Unknown => pack(vec![(2, text("unknown"))]),
                    Lookup::Request(id, state, expires) => {
                        let outcome = match state {
                            PendingState::Pending => "pending",
                            PendingState::Closed => "closed",
                            PendingState::Approved => "approved",
                        };
                        let mut body = vec![(1, bytes(&id)), (2, text(outcome))];
                        if let Some(expires) = expires {
                            body.push((3, Uint(expires)));
                        }
                        pack(body)
                    }
                };
                return Ok(("ok", body));
            }
            Login::Open => {
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                match store.remote(&proof) {
                    Ok(session) => opened(&session, "standalone", features)?,
                    Err(denied) => {
                        let Ok(d) = store.departed(&proof) else {
                            return Err(standing(store, &proof, features, now, denied).into());
                        };
                        *state = State::Departed(proof, None);
                        return Ok(("ok", departed_body(&d, "standalone")));
                    }
                }
            }
            Login::Bot => {
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                crate::bot::opened(&store.bot(&proof)?)?
            }
            Login::TicketChallenge { .. } => {
                ensure(features.account_devices)?;
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                // Consume the hello challenge; no session.
                let c = store.ticket_challenge(&proof, now)?;
                return Ok(("ok", c.encode()));
            }
            Login::DeviceTicket(_) => {
                ensure(features.account_devices)?;
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                let group = proof.group().ok_or(wire::Invalid)?;
                let linked = store.redeem_ticket(self.backend.account()?, &proof, now)?;
                let status = match linked.state {
                    spaces_store::Linked::Active => None,
                    spaces_store::Linked::Suspended => Some("suspended"),
                    spaces_store::Linked::Revoked => Some("revoked"),
                };
                if let Some(status) = status {
                    // Only the original device identity, and no session.
                    return Ok((
                        "ok",
                        pack(vec![
                            (1, bytes(&linked.member)),
                            (3, bytes(&linked.device)),
                            (8, text(status)),
                        ]),
                    ));
                }
                // As for an approved device: the keeper's head must
                // carry it before the gate serves it.
                crate::gate::device_pending(
                    group,
                    linked.member,
                    proof.actor().fingerprint(),
                    true,
                );
                account_opened(&store.remote(&proof)?, features)?
            }
            Login::AccountOpen(_) => {
                ensure(features.account_devices)?;
                ensure(creator.is_none_or(|c| proof.actor() != c))?;
                let session = store
                    .account_open(self.backend.account()?, &proof, now)
                    .map_err(|e| standing(store, &proof, features, now, e))?;
                account_opened(&session, features)?
            }
            Login::RevokeStatement(_) => {
                ensure(features.account_devices)?;
                // The statement is the authority; the proof's key may
                // be any key, and no session follows.
                let body = match store.revoke_statement(&proof, now)? {
                    spaces_store::Revoked::Ready => pack(vec![(1, text("ready"))]),
                    spaces_store::Revoked::Revoked { member, key, .. } => {
                        crate::gate::device_pending(
                            proof.group().ok_or(wire::Invalid)?,
                            member,
                            key.fingerprint(),
                            false,
                        );
                        pack(vec![(1, text("revoked"))])
                    }
                    spaces_store::Revoked::HandoffNeeded(tags) => pack(vec![
                        (1, text("handoff_needed")),
                        (2, Array(tags.iter().map(|t| bytes(t)).collect())),
                    ]),
                };
                return Ok(("ok", body));
            }
        };
        *state = State::Active {
            proof,
            grant: None,
            channel_cursor: None,
            features,
            read_member: None,
            upload: None,
        };
        Ok(("ok", body))
    }
}

fn creation(state: &State, frame: &Frame) -> Option<(PublicKey, Id)> {
    let State::Active { proof, .. } = state else {
        return None;
    };
    if !matches!(proof.login(), Login::Creator)
        || !matches!(frame.kind.as_str(), "command" | "status")
    {
        return None;
    }
    let signed = single(&frame.body).ok()?;
    let (mutation, _) = wire::Mutation::verify_record(&signed, proof.actor(), None, None).ok()?;
    Some((proof.actor(), mutation.op))
}

/// An account device's `open` answer: also its `fresh until` (field 9), so
/// the client shows the server's bound and never extends it itself.
fn account_opened(session: &RemoteSession<'_>, features: Features) -> Result<Vec<u8>> {
    let mut f = Fields::decode(&opened(session, "standalone", features)?)?;
    let mut items: Vec<(u64, wire::Value)> = (1..=7)
        .map(|n| f.optional(n).map(|v| (n, v)))
        .collect::<Option<_>>()
        .ok_or(wire::Invalid)?;
    if let Some(until) = session.account_fresh_until()? {
        items.push((9, Uint(until)));
    }
    Ok(pack(items))
}

fn opened(session: &RemoteSession<'_>, mode: &str, features: Features) -> Result<Vec<u8>> {
    // A device that connects without an ability it declared withdraws it
    // (`docs/groups-wire-caps.md` 8.1): only a newer declaration restores it.
    session.private_withdraw(&features.abilities())?;
    let view = session.view()?;
    let people = view.people.ok_or(wire::Invalid)?;
    let me = people
        .members
        .iter()
        .find(|m| m.id == people.me)
        .ok_or(wire::Invalid)?;
    Ok(pack(vec![
        (1, bytes(&me.id)),
        (2, text(&me.role)),
        (3, bytes(&people.device)),
        (4, Uint(1)),
        (5, Uint(1)),
        (6, Uint(view.revision)),
        (7, text(mode)),
    ]))
}

/// A refused account device learns why, `suspended` or `revoked`, only on
/// a client that declared `account-devices` and only after its own proof
/// verified; every other caller keeps the original refusal
/// (`access_denied`).
fn standing(
    store: &Service,
    proof: &Proof,
    features: Features,
    now: u64,
    refused: spaces_store::Error,
) -> spaces_store::Error {
    let named = match (features.account_devices, proof.group()) {
        (true, Some(group)) => store
            .device_standing(group, proof.actor(), now)
            .ok()
            .flatten(),
        _ => None,
    };
    match named {
        Some(refusal) => spaces_store::Error::Account(refusal),
        None => refused,
    }
}

/// Managed `initialize` and `open`. Every other login is refused here.
/// What a managed authentication leaves on the socket.
/// Only the departed device's own identity and receipt revision.
fn departed_body(d: &spaces_store::Departed, mode: &str) -> Vec<u8> {
    pack(vec![
        (1, bytes(&d.member)),
        (2, text("departed")),
        (3, bytes(&d.device)),
        (4, Uint(1)),
        (5, Uint(1)),
        (6, Uint(d.revision)),
        (7, text(mode)),
    ])
}

impl Engine {
    /// Handle `reauth` on a subscribed socket without tearing down the subscription.
    /// Returns `(reply_frame, ok)`. On error, the caller closes the socket.
    pub fn reauth_live(&self, state: &mut State, request: Frame) -> (Frame, bool) {
        let reply = self.respond(state, request);
        let ok = reply.kind == "ok";
        (reply, ok)
    }

    /// Kept out of `dispatch` so its frame stays small in debug builds.
    #[inline(never)]
    fn departed_status(
        &self,
        proof: &Proof,
        live: Option<&Live>,
        body: &[u8],
        now: u64,
    ) -> Result<(&'static str, Vec<u8>)> {
        let signed = single(body)?;
        let (receipt, _) = match (&self.backend, live) {
            (Backend::Standalone { store, .. }, None) => store.departed_status(proof, &signed)?,
            (Backend::Managed(m), Some(live)) => {
                ensure(!m.denials.denied_since(&live.endpoint_ref, live.denial_seq))?;
                let a = m.assignments.current(
                    live.grant.receipt.space_id,
                    live.grant.receipt.epoch,
                    now,
                )?;
                ensure(a.limits == live.grant.limits && a.history_days == live.history_days)?;
                let grant = live.effective_grant(&a, now, Instant::now());
                m.store.departed_status(grant, &signed)?
            }
            _ => return Err(wire::Invalid.into()),
        };
        Ok(("ok", pack(vec![(1, Uint(receipt.revision))])))
    }
}

enum Admitted {
    /// A member session.
    Session(Box<Live>),
    /// A device revoked by its own leave or delete: status for that only.
    Departed(Box<Live>),
    /// One reply, then close. The pass's endpoint and the denial sequence
    /// read before it was checked still gate that reply.
    Once([u8; 32], u64),
}

fn managed_auth(
    m: &Managed,
    proof: &Proof,
    features: Features,
    now: u64,
) -> Result<(Vec<u8>, Admitted)> {
    // Read before any pass is checked, so no denial slips between.
    let denial_seq = m.denials.seq();
    match proof.login() {
        Login::ManagedOpen { pass } => {
            let (verified, grant) = m.grant(proof, pass, "open", now)?;
            let live = Box::new(Live::new(
                grant,
                &verified,
                denial_seq,
                "open",
                now,
                Instant::now(),
            ));
            match m.store.open_or_bind(grant, now) {
                Ok(session) => Ok((
                    opened(&session, "managed", features)?,
                    Admitted::Session(live),
                )),
                Err(denied) => match m.store.departed(grant) {
                    Ok(d) => Ok((departed_body(&d, "managed"), Admitted::Departed(live))),
                    Err(_) => Err(denied.into()),
                },
            }
        }
        Login::ManagedBot { pass } => {
            let (verified, grant) = m.grant(proof, pass, "bot", now)?;
            let body = crate::bot::opened(&m.store.bot(grant)?)?;
            Ok((
                body,
                Admitted::Session(Box::new(Live::new(
                    grant,
                    &verified,
                    denial_seq,
                    "bot",
                    now,
                    Instant::now(),
                ))),
            ))
        }
        Login::ManagedJoin {
            pass,
            invite,
            display,
        } => {
            let (verified, grant) = m.grant(proof, pass, "join", now)?;
            ensure(verified.invite_id == Some(*invite))?;
            let p = m.store.request_join(grant, *invite, display, now)?;
            // Like standalone: no member session; the approved device opens later.
            Ok((
                pack(vec![(1, bytes(&p.id)), (2, Uint(p.expires))]),
                Admitted::Once(verified.endpoint_ref, denial_seq),
            ))
        }
        Login::ManagedPending { pass, id, cancel } => {
            // The applicant's join pass: same key, bound to the request's invite.
            let (verified, grant) = m.grant(proof, pass, "join", now)?;
            let invite = verified.invite_id.ok_or(wire::Invalid)?;
            let outcome = match m.store.pending_request(grant, *id, *cancel, invite, now)? {
                PendingState::Pending => "pending",
                PendingState::Closed => "closed",
                PendingState::Approved => "approved",
            };
            Ok((
                pack(vec![(1, bytes(id)), (2, text(outcome))]),
                Admitted::Once(verified.endpoint_ref, denial_seq),
            ))
        }
        Login::Initialize {
            pass,
            op,
            name,
            display,
        } => {
            let (verified, grant) = m.grant(proof, pass, "initialize", now)?;
            ensure(verified.creation_op_id == Some(*op))?;
            let created = m.store.initialize(grant, *op, name, display)?;
            // The initialize pass authorizes nothing further on this socket.
            let body = pack(vec![
                (1, bytes(&created.group)),
                (2, bytes(&created.owner)),
                (3, bytes(&created.general)),
                (4, Uint(1)),
            ]);
            Ok((body, Admitted::Once(verified.endpoint_ref, denial_seq)))
        }
        _ => Err(wire::Invalid.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_store::StageReceipt;

    const LIMITS: GroupLimits = GroupLimits {
        version: 1,
        max_people: 4,
        max_bytes: 4096,
        read_only: false,
    };

    fn grant(deadline: Instant) -> ManagedGrant {
        ManagedGrant {
            receipt: StageReceipt {
                space_id: [1; 16],
                epoch: 1,
                job_id: [2; 16],
                handle: [3; 16],
            },
            limits: LIMITS,
            person_ref: [0; 32],
            endpoint_ref: [0; 32],
            device: SoftwareKey::from_secret_bytes(&[4; 32])
                .unwrap()
                .public_key(),
            deadline,
        }
    }

    /// Decoded from a record rather than a struct literal, so the fixture
    /// does not depend on which optional pass fields exist.
    fn pass(expires: u64) -> SpacePass {
        use mousse_net_core::cbor::{encode, Value::*};
        let b = |n: usize| Bytes(vec![0; n]);
        SpacePass::decode(&encode(&Map(vec![
            (1, Text(spaces_core::pass::PASS_DOMAIN.into())),
            (2, b(8)),
            (3, b(16)),
            (4, Bytes(vec![1; 16])),
            (5, b(32)),
            (6, Uint(1)),
            (7, b(32)),
            (8, b(32)),
            (9, Text("open".into())),
            (10, Uint(expires.saturating_sub(60_000))),
            (11, Uint(expires)),
            (12, Text("full".into())),
            (13, Map(vec![(1, Uint(4)), (2, Uint(4096)), (3, Uint(0))])),
            (14, Uint(1)),
            (16, b(32)),
            (17, b(16)),
        ])))
        .unwrap()
    }

    fn live(deadline: Instant) -> Live {
        Live {
            grant: grant(deadline),
            pass_deadline: deadline,
            history_days: 0,
            endpoint_ref: [0; 32],
            denial_seq: 0,
            purpose: "open",
            expires: 1_000,
        }
    }

    #[test]
    fn renewal_never_revives_an_expired_session() {
        // The reauth arrived in time but waited for its turn past the deadline.
        let t = Instant::now();
        let mut l = live(t);
        let fresh = grant(t + Duration::from_secs(60));
        assert!(l
            .renew(
                &pass(2_000),
                fresh,
                2_000,
                t,
                1_000,
                t + Duration::from_millis(1)
            )
            .is_err());
        assert_eq!(l.grant.deadline, t);
    }

    #[test]
    fn renewal_reports_the_end_its_deadline_uses() {
        let t = Instant::now();
        let mut l = live(t + Duration::from_secs(1));
        let fresh = grant(t + Duration::from_secs(60));
        // The lease, not the pass, bounds this end.
        assert_eq!(
            l.renew(&pass(90_000), fresh, 61_000, l.grant.deadline, 1_000, t)
                .unwrap(),
            61_000
        );
        assert_eq!(l.grant.deadline, fresh.deadline);
        assert_eq!(l.expires, 90_000);
    }

    #[test]
    fn renewal_refuses_a_pass_that_does_not_extend() {
        let t = Instant::now();
        let mut l = live(t + Duration::from_secs(1));
        assert!(l
            .renew(
                &pass(1_000),
                grant(t + Duration::from_secs(60)),
                1_000,
                l.grant.deadline,
                1_000,
                t
            )
            .is_err());
    }
}

#[cfg(test)]
mod failure_tests {
    use super::failure;
    use rusqlite::ffi;
    use spaces_store::Error;

    fn sqlite(code: i32) -> Error {
        Error::Storage(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None))
    }

    #[test]
    fn storage_faults_are_private_before_a_session_and_unavailable_after() {
        let denied = Error::Policy(spaces_core::Error::Denied);
        let mut disk_faults = vec![
            sqlite(ffi::SQLITE_FULL),
            sqlite(ffi::SQLITE_IOERR_WRITE),
            sqlite(ffi::SQLITE_IOERR_FSYNC),
            Error::Io(std::io::ErrorKind::StorageFull.into()),
        ];
        #[cfg(windows)]
        disk_faults.push(Error::Io(std::io::Error::from_raw_os_error(1117)));
        #[cfg(unix)]
        disk_faults.push(Error::Io(std::io::Error::from_raw_os_error(5)));
        // Pre-session: an unknown Group (Denied) and a known Group with a full
        // or failing disk return the same answer to an unauthorized peer.
        for err in &disk_faults {
            assert!(err.is_disk_fault(), "{err:?}");
            assert_eq!(
                failure(Some(err), false, false),
                failure(Some(&denied), false, false),
                "{err:?}"
            );
            assert_eq!(failure(Some(err), false, false), ("access_denied", 0));
            assert_eq!(
                failure(Some(err), true, false),
                ("storage_unavailable", 1),
                "{err:?}"
            );
            assert_eq!(
                failure(Some(err), false, true),
                ("storage_unavailable", 1),
                "{err:?}"
            );
        }
        // Other storage faults stay private until a session is established.
        for err in [sqlite(ffi::SQLITE_CORRUPT), Error::Invalid, Error::Busy] {
            assert_eq!(failure(Some(&err), false, false), ("access_denied", 0));
        }
        assert_eq!(
            failure(Some(&sqlite(ffi::SQLITE_CORRUPT)), true, false),
            ("storage_unavailable", 1)
        );
        assert_eq!(failure(Some(&Error::Busy), true, false), ("busy", 1));
    }
}

#[cfg(test)]
mod abilities_tests;
#[cfg(test)]
mod body_tests;
#[cfg(test)]
mod long_names_tests;
#[cfg(test)]
mod pages_tests;
#[cfg(test)]
mod unbounded_tests;

#[cfg(test)]
mod upload_tests {
    use super::*;

    fn part(digest: [u8; 32], at: u64, bytes: &[u8]) -> Vec<u8> {
        let bytes = Bytes(bytes.to_vec());
        pack(vec![(1, Bytes(digest.to_vec())), (2, Uint(at)), (3, bytes)])
    }

    #[test]
    fn an_upload_runs_only_whole_in_order_once_and_within_its_room() {
        let signed = vec![7; 30_000];
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&signed).into();
        let named = pack(vec![(2, Bytes(digest.to_vec()))]);
        let room = || Ok(30_000);
        let cut = wire::COMMAND_PART;
        let mut slot = None;
        // Nothing yet, a part from the middle, and an empty or oversized one.
        assert!(Upload::signed(&mut slot, &named).is_err());
        assert!(Upload::add(&mut slot, &part(digest, 5, &signed[..9]), room).is_err());
        assert!(Upload::add(&mut slot, &part(digest, 0, &[]), room).is_err());
        assert!(Upload::add(&mut slot, &part(digest, 0, &signed[..=cut]), room).is_err());

        let first = part(digest, 0, &signed[..cut]);
        assert_eq!(Upload::add(&mut slot, &first, room).unwrap(), cut as u64);
        // A repeated, skipped or foreign part adds nothing.
        for (d, at) in [(digest, 1), (digest, 2 * cut as u64), ([1; 32], cut as u64)] {
            assert!(Upload::add(&mut slot, &part(d, at, &signed[..9]), room).is_err());
        }
        // Run too early: refused, and what was there is gone.
        assert!(Upload::signed(&mut slot, &named).is_err());
        assert!(slot.is_none());

        // Whole and in order, after starting over.
        for _ in 0..2 {
            for (n, bytes) in signed.chunks(cut).enumerate() {
                Upload::add(&mut slot, &part(digest, (n * cut) as u64, bytes), room).unwrap();
            }
        }
        assert_eq!(Upload::signed(&mut slot, &named).unwrap(), signed);
        assert!(Upload::signed(&mut slot, &named).is_err());

        // One byte more than the Group's room is refused and freed.
        let small = || Ok(cut + 1);
        Upload::add(&mut slot, &first, small).unwrap();
        let over = part(digest, cut as u64, &signed[..2]);
        let err = Upload::add(&mut slot, &over, small).unwrap_err();
        assert_eq!(failure(err.downcast_ref(), true, false).0, "limit");
        assert!(slot.is_none());
    }
}
