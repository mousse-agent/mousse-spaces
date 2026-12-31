//! The only signing entry points accept typed Space records.
pub mod account;
pub mod answer;
pub mod approvals;
pub mod body;
pub mod bot_keys;
pub mod bot_limits;
pub mod directory;
pub mod files;
pub mod genesis;
pub mod identity;
pub mod legacy;
pub mod local;
pub mod mentions;
pub mod owner;
pub mod private;
pub mod reactions;
pub mod requests;
mod signer;
pub mod unread;
pub use signer::{Purpose, SpaceRecord, SpaceSigner};

use crate::{read_label, Id, PublicKey, Selection};
pub use mousse_net_core::cbor::{Fields, Value};
use mousse_net_core::{
    cbor::{encode, FieldError},
    identity::SoftwareKey,
    relay_hosted::records::SignedEnvelope,
};
use sha2::{Digest, Sha256};
use Value::*;

pub const PROTOCOL: &str = "mousse.spaces.v1";
pub const PATH: &str = "/spaces/v1";
pub const FRAME: usize = 256 * 1024;
pub const CONTROL: usize = 16 * 1024;
pub const MESSAGE: usize = 16 * 1024;
pub const MAX: u64 = i64::MAX as u64;
/// Declared in `hello` field 3 by clients that accept history pages
/// starting after a retention floor (history field 5).
pub const FEATURE_RETENTION_FLOOR: &str = "retention-floor";
/// Declared in `hello` field 3 by clients that accept optional signed
/// message annotations on live `message` events (event field 6).
pub const FEATURE_LIVE_ANNOTATIONS: &str = "live-annotations";
/// Declared in `hello` field 3 by clients that accept optional `addedAt`
/// timestamps on `device.list` items (field 4).
pub const FEATURE_DEVICE_ADDED_AT: &str = "device-added-at";
/// Declared in `hello` field 3, and echoed in `challenge` field 2 by servers
/// that page `device.list` requests: such a client may send the request
/// cursor (field 3), and gets the requests by ID after it, at most
/// [`DEVICE_REQUEST_PAGE`], with the next cursor in field 4.
pub const FEATURE_DEVICE_REQUEST_PAGES: &str = "device-request-pages";
/// Open device requests in one `device.list` reply.
pub const DEVICE_REQUEST_PAGE: u64 = 64;
/// Declared in `hello` field 3 by clients that accept inactive bot entries
/// (field 6 set to 1) in `group.roster` bot pages.
pub const FEATURE_INACTIVE_BOTS: &str = "inactive-bots";
/// Declared in `hello` field 3 (and echoed in `challenge` field 2 by capable
/// servers) to negotiate member-scoped read-position sync (`read.advance`,
/// optional `maxRead` field 6 on `ChannelSummary`, and private `"read"` live
/// events).
pub const FEATURE_READ_SYNC: &str = "read-sync";
/// Echoed in `challenge` field 2 by servers that serve rosters of any size:
/// `group.roster` pages of up to `directory::ROSTER_PAGE` rows,
/// `channel.info` without its ID lists, `channel.roster` and paged
/// `bot.pending`.
pub const FEATURE_LARGE_ROSTERS: &str = "large-rosters";
/// Echoed in `challenge` field 2 by servers that take a signed command too
/// large for one frame as `command.part` frames, then run it by its digest.
pub const FEATURE_LARGE_COMMANDS: &str = "large-commands";
/// Echoed in `challenge` field 2 by servers that answer `channel.unread`
/// ([`unread`]): unread counts that leave out the caller's own messages from
/// every one of its devices. A client never declares it.
pub const FEATURE_UNREAD: &str = "unread-own";
/// Bytes of a signed command in one `command.part`.
pub const COMMAND_PART: usize = 12 * 1024;
/// Declared in `hello` field 3 (and echoed in `challenge` field 2 by capable
/// servers) to allow `reauth` frames on a subscribed socket so managed live
/// connections stay open across pass renewals.
pub const FEATURE_LIVE_REAUTH: &str = "live-reauth";
/// Declared in `hello` field 3 (and echoed in `challenge` field 2 by capable
/// servers) to negotiate resumable watches (optional start cursors, revision
/// and read-mark baselines, floor and visibility diffs, and `reset_required`).
pub const FEATURE_WATCH_RESUME: &str = "watch-resume";
/// Declared in `hello` field 3 with `watch-resume`, and echoed in `challenge`
/// field 2 by servers that keep a channel visibility log. A `changed` event
/// then names only the channels whose visibility changed since the watch's
/// last revision, in pages: every page but the last carries field 9 = 1 and
/// the revision it runs up to, which the client takes only from the last.
/// A watch is reset only when it is behind what the log keeps.
pub const FEATURE_WATCH_CHANGES: &str = "watch-changes";
/// The server keeps roles and bots' `answer` rights, serves `role.list` and
/// `right.read`, and checks a bot's reply against the right of the person it
/// answers (`send` field 3). Echoed by every server that has it.
pub const FEATURE_ROLES: &str = "roles-v1";
/// Echoed in `challenge` field 2 only by servers whose private conversations
/// gate is open: the `private.*` frames of [`private`]. Draft.
pub const FEATURE_PRIVATE: &str = "private-v0";
/// PENDING architecture review (D7). Declared in `hello` field 3 by clients
/// that read a bot's signed kind, and echoed in `challenge` field 2 by servers
/// that record it: `bot.register` key 4 and `group.roster` bot key 7. Without
/// the echo a client must refuse to register a personal bot.
pub const FEATURE_PERSONAL: &str = "personal-v0";
/// Echoed in `challenge` field 2 by servers that take any number of `hello`
/// field 3 names within a `CONTROL` frame. Older servers refuse more than
/// [`OLD_HELLO_NAMES`].
pub const FEATURE_HELLO_NAMES: &str = "hello-names-v1";
/// The most `hello` field 3 names a server without
/// [`FEATURE_HELLO_NAMES`] takes.
pub const OLD_HELLO_NAMES: usize = 16;
/// Stage W (`docs/groups-wire-caps.md`, section 3). Declared by clients that
/// read the mentions extension (history row field 5, live event field 7, bot
/// `mentions` row field 8). A server's echo means it enforces no count caps:
/// mentions past 32 in the extension, no store count caps, and rosters and
/// device requests read by page. Records still fit one `send` frame
/// ([`SEND`]); larger ones need parts, a separate future feature (`parts-v1`).
/// A client writes over an old cap only on a connection that got the echo.
pub const FEATURE_UNBOUNDED: &str = "unbounded-v1";
/// Files in Group channel messages (`wire::files`): declared in `hello`
/// field 3 and echoed in `challenge` field 2 by servers that keep them. Only
/// with the echo may a client send `file.begin`, `file.part`, `file.read` or
/// a `send` with files, and only a declared connection gets file records on
/// history and mention rows.
pub const FEATURE_FILES: &str = "files-v1";
/// Stage L (`docs/groups-wire-caps.md`, section 3; #208): content larger than
/// one frame, first message bodies over [`MESSAGE`] ([`body`]), carried by
/// files' uploads. Neither declared nor echoed until Stage L is complete.
pub const FEATURE_PARTS: &str = "parts-v1";
/// Declared by a client whose host reads names past the old writer limits
/// (120 characters, 64 for roles) and directory pages shorter than their
/// limit that still end at their cursor. `unbounded-v1` does not imply it:
/// clients that declare that one still refuse such names. A server sends
/// such a name only to a connection that declared this.
pub const FEATURE_LONG_NAMES: &str = "long-names-v1";
/// Echoed in `challenge` field 2 by servers that record a bot's mentions of
/// other bots under a person's message (never declared by clients). Only
/// then may a bot's `mentions` request carry field 3 = 1, which asks for
/// those rows too, each with its root as row field 9.
pub const FEATURE_BOT_ASKS: &str = "bot-asks-v1";
/// Echoed in `challenge` field 2 by servers that take `send` field 8, from a
/// bot or a person (never declared by clients): the Group revision the
/// message may commit at.
/// It commits only while the Group is at exactly that revision, checked in
/// the transaction that stores it, else `stale_revision` and nothing is kept.
/// Every change of who reads a channel takes a new revision, so a message
/// never reaches readers other than those its sender checked. A retry of a
/// message that already committed is answered whatever the revision is now.
/// Without the echo a client sends no such field.
pub const FEATURE_GUARDED_SEND: &str = "guarded-send-v1";
/// Echoed in `challenge` field 2 by servers that keep bot limits
/// ([`bot_limits`]): which bots a bot's reply may start, set by the bot's
/// owner. Never declared by clients. Only with the echo may a client send
/// `bot.limits.set` or `bot.limits.read`.
pub const FEATURE_BOT_LIMITS: &str = "bot-limits-v1";
/// Echoed by every server that reads `role.list` in pages
/// ([`roles::RolePage`]); clients do not declare it. A client asks for pages
/// only where it was echoed, and asks the whole list in one reply elsewhere.
pub const FEATURE_ROLE_PAGES: &str = "role-pages";
/// Echoed by every server that reads `private.devices` in pages
/// ([`private::DevicesPage`]); clients do not declare it. A client asks for
/// pages only where it was echoed, and for the whole list elsewhere.
pub const FEATURE_PRIVATE_PAGES: &str = "private-pages";
/// Echoed by every server that serves `private.keys` ([`private::Keys`]);
/// clients do not declare it.
pub const FEATURE_PRIVATE_KEYS: &str = "private-keys";
pub type Hash = [u8; 32];
#[derive(Debug, thiserror::Error)]
#[error("invalid_record")]
pub struct Invalid;
impl From<FieldError> for Invalid {
    fn from(_: FieldError) -> Self {
        Self
    }
}
pub type Result<T> = std::result::Result<T, Invalid>;
pub fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Invalid)
    }
}
pub fn bytes(b: &[u8]) -> Value {
    Bytes(b.to_vec())
}
pub fn text(s: &str) -> Value {
    Text(s.into())
}
pub fn key(k: PublicKey) -> Value {
    bytes(k.as_bytes())
}
pub fn public(f: &mut Fields, n: u64) -> Result<PublicKey> {
    PublicKey::from_sec1(&f.bytes(n)?).map_err(|_| Invalid)
}
pub fn optional_public(f: &mut Fields, n: u64) -> Result<Option<PublicKey>> {
    match f.optional(n) {
        None => Ok(None),
        Some(Bytes(b)) => Ok(Some(PublicKey::from_sec1(&b).map_err(|_| Invalid)?)),
        _ => Err(Invalid),
    }
}
pub fn pack(mut items: Vec<(u64, Value)>) -> Vec<u8> {
    items.sort_unstable_by_key(|p| p.0);
    encode(&Map(items))
}
pub fn optional_id(f: &mut Fields, n: u64) -> Result<Option<Id>> {
    match f.optional(n) {
        None => Ok(None),
        Some(Bytes(b)) => Ok(Some(b.try_into().map_err(|_| Invalid)?)),
        _ => Err(Invalid),
    }
}
pub fn count(f: &mut Fields, n: u64) -> Result<u64> {
    let v = f.uint(n)?;
    ensure(v <= MAX)?;
    Ok(v)
}
pub fn flag(f: &mut Fields, n: u64) -> Result<bool> {
    match f.uint(n)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Invalid),
    }
}
/// A name on the wire: any [`read_label`], so a longer name still reads. A
/// server checks the writer limits for a client without `long-names-v1`
/// ([`Login::within_name_limits`], [`crate::Command::within_name_limits`]).
fn shown(f: &mut Fields, n: u64) -> Result<String> {
    let s = f.text(n)?;
    ensure(read_label(&s).map_err(|_| Invalid)? == s)?;
    Ok(s)
}
fn sign(record: Vec<u8>, k: &SoftwareKey) -> Vec<u8> {
    SignedEnvelope::sign(record, k).encode()
}
fn checked(raw: &[u8], k: PublicKey) -> Result<Vec<u8>> {
    let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
    env.verify(&k).map_err(|_| Invalid)?;
    Ok(env.record)
}
/// The default most one `send` (or `event`) frame holds, encoded: the message
/// (at most `MESSAGE + 512`), its annotation and every other record that rides
/// inline (the mentions extension). A server refuses a larger frame before
/// decoding or verifying anything in it (its socket limit and
/// [`Frame::decode_with`]); a record that can grow past what fits goes by
/// reference or in parts instead (`docs/groups-wire-caps.md` 7). Events and
/// every session without a wider bound keep it.
pub const SEND: usize = MESSAGE + 2048;

/// The bytes a page of rows (history, bot `mentions`) may take in one reply
/// frame: [`FRAME`] less room for the reply's own envelope.
pub const ROWS: usize = FRAME - 8 * 1024;
/// The encoding bytes counted for each row besides the records it carries.
pub const ROW_OVERHEAD: usize = 64;

/// Whether one row carrying `bytes` of records fits a reply page on its
/// own: what a server's page cut and a bot reply's admission both use.
pub fn row_fits(bytes: usize) -> bool {
    bytes.saturating_add(ROW_OVERHEAD) <= ROWS
}

/// The `send` bound of a session: [`SEND`], or [`FRAME`] once the session
/// negotiated files (`files-v1`), whose `send` carries the files record.
/// Callers pass `false` until files exist.
pub fn send_bound(files: bool) -> usize {
    if files {
        FRAME
    } else {
        SEND
    }
}

/// Whether a `send` frame for `group` with this body fits `bound` (from
/// [`send_bound`]). Generic over what the body carries: a sender checks the
/// whole encoded frame and refuses an oversized one locally (a format bound,
/// `limit`).
pub fn send_fits(group: Id, body: &[u8], bound: usize) -> bool {
    let frame = Frame {
        kind: "send".into(),
        id: [0; 16],
        group: Some(group),
        body: body.to_vec(),
    };
    frame.encode().len() <= bound
}

pub struct Frame {
    pub kind: String,
    pub id: Id,
    pub group: Option<Id>,
    pub body: Vec<u8>,
}
impl Frame {
    /// These reads always fit in a single control reply, including the envelope.
    pub fn reply_limit(request_kind: &str) -> usize {
        match request_kind {
            "channel.list" | "channel.info" | "channel.roster" => CONTROL,
            _ => FRAME,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut m = vec![
            (1, Uint(1)),
            (2, text(&self.kind)),
            (3, bytes(&self.id)),
            (5, bytes(&self.body)),
        ];
        if let Some(g) = self.group {
            m.push((4, bytes(&g)))
        }
        pack(m)
    }
    /// [`Self::decode_with`] at the default `send` bound, [`SEND`].
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with(raw, SEND)
    }

    /// Decode a frame, taking the `send` bound from the caller's session
    /// ([`send_bound`]), which also bounds a `file.part`; `event` frames always
    /// keep [`SEND`].
    pub fn decode_with(raw: &[u8], send: usize) -> Result<Self> {
        ensure(raw.len() <= FRAME)?;
        let mut f = Fields::decode(raw)?;
        ensure(f.uint(1)? == 1)?;
        let kind = f.text(2)?;
        ensure(
            kind.len() <= 32
                && (raw.len() <= CONTROL
                    || kind == "ok"
                    || ((kind == "send" || kind == "file.part") && raw.len() <= send)
                    || (kind == "event" && raw.len() <= SEND)),
        )?;
        let frame = Self {
            kind,
            id: f.fixed(3)?,
            group: optional_id(&mut f, 4)?,
            body: f.bytes(5)?,
        };
        f.finish()?;
        Ok(frame)
    }
}

/// The furthest ahead a server challenge's expiry may lie by the client's
/// clock: its one-minute lifetime plus 30 seconds for the server's clock to
/// run ahead of the client's (as `spec/pass.md` allows for `issuedAt`).
pub const CHALLENGE_MAX_MS: u64 = 90_000;

pub struct Challenge {
    pub client: Hash,
    pub nonce: Hash,
    pub expires: u64,
}
impl Challenge {
    pub fn signed(&self, server: &SoftwareKey) -> Vec<u8> {
        sign(
            pack(vec![
                (1, text("mousse-spaces-hello-v1")),
                (2, Uint(1)),
                (3, bytes(&self.client)),
                (4, bytes(&self.nonce)),
                (5, Uint(self.expires)),
                (6, key(server.public_key())),
            ]),
            server,
        )
    }
    pub fn verify(raw: &[u8], server: PublicKey, client: Hash, now: u64) -> Result<Self> {
        let mut f = Fields::decode(&checked(raw, server)?)?;
        ensure(
            f.text(1)? == "mousse-spaces-hello-v1"
                && f.uint(2)? == 1
                && f.fixed::<32>(3)? == client,
        )?;
        let out = Self {
            client,
            nonce: f.fixed(4)?,
            expires: count(&mut f, 5)?,
        };
        // The server sets `expires` from its own clock, one minute ahead. A
        // client clock that runs a little behind the server's must still
        // accept it: the client's own nonce already makes the challenge
        // fresh, so this bound only refuses challenges that claim far too
        // long. It allows the same 30 seconds of skew as a Space pass.
        ensure(
            public(&mut f, 6)? == server
                && now < out.expires
                && out.expires <= now.saturating_add(CHALLENGE_MAX_MS),
        )?;
        f.finish()?;
        Ok(out)
    }
    /// The signing key a server names in its hello, read before it is
    /// trusted. The caller compares it with a fingerprint it already holds,
    /// then verifies the challenge with it; on its own it proves nothing.
    pub fn named_server(raw: &[u8]) -> Result<PublicKey> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        public(&mut Fields::decode(&env.record)?, 6)
    }
}
#[derive(Clone)]
pub enum Login {
    Creator,
    Open,
    Join {
        invite: Id,
        display: String,
    },
    PendingStatus(Id),
    PendingCancel(Id),
    /// Find this applicant key's own request for one invitation, read-only.
    PendingFind(Id),
    /// Check (`cancel` false) or cancel a hosted join with its `join` pass.
    ManagedPending {
        pass: Vec<u8>,
        id: Id,
        cancel: bool,
    },
    /// A new key asks to join an existing member. Another active device of
    /// that member must approve it before the key can open the Group.
    AddDevice {
        member: Id,
    },
    /// Open a hosted Space with a Plus-issued pass (`spec/pass.md`).
    ManagedOpen {
        pass: Vec<u8>,
    },
    /// Redeem an invite to a hosted Space with a `join` pass (`spec/pass.md`).
    ManagedJoin {
        pass: Vec<u8>,
        invite: Id,
        display: String,
    },
    /// A registered bot proves its own key. It reads and posts only where it was given access.
    Bot,
    /// A registered bot opens a hosted Space with a `bot` pass naming its key.
    ManagedBot {
        pass: Vec<u8>,
    },
    /// Bind the owner in an assigned, staged hosted Space.
    Initialize {
        pass: Vec<u8>,
        op: Id,
        name: String,
        display: String,
    },
    /// A new key asks for a one-time challenge for one device ticket
    /// (`account::TicketChallenge`). Never opens a session.
    TicketChallenge {
        member: Id,
        ticket: Id,
    },
    /// A new key redeems a device ticket of an account computer.
    DeviceTicket(account::Redeem),
    /// An account device opens with the newest Plus list naming it (F3):
    /// renewal and recovery from suspension in one path.
    AccountOpen(account::Refresh),
    /// Revoke the device a signed revoke statement names. The proof's key
    /// may be any key: the statement is the authority. Never opens a session.
    RevokeStatement(account::Revocation),
}
impl Action {
    /// Refuse a name past the writer limits ([`crate::MAX_LABEL_CHARS`],
    /// [`crate::rights::MAX_ROLE_NAME`] for a role): what a client checks
    /// before writing to a server that did not echo `long-names-v1`.
    pub fn within_name_limits(&self) -> Result<()> {
        let over = |n: &String, limit| n.chars().count() > limit;
        let label = crate::MAX_LABEL_CHARS;
        ensure(!match self {
            Self::Create(o) => over(&o.name, label) || over(&o.display, label),
            Self::Private(name)
            | Self::Rename(name)
            | Self::RegisterBot { name, .. }
            | Self::RegisterPersonalBot { name, .. } => over(name, label),
            Self::CreateChannel(s) | Self::UpdateChannel(_, s) => over(&s.name, label),
            Self::SaveRole { name, .. } => over(name, crate::rights::MAX_ROLE_NAME),
            _ => false,
        })
    }
}

impl Login {
    /// Refuse a Group or display name past [`crate::MAX_LABEL_CHARS`]: what
    /// a server asks of a client without `long-names-v1`.
    pub fn within_name_limits(&self) -> Result<()> {
        let names: &[&String] = match self {
            Self::Join { display, .. } | Self::ManagedJoin { display, .. } => &[display],
            Self::Initialize { name, display, .. } => &[name, display],
            _ => &[],
        };
        ensure(
            names
                .iter()
                .all(|n| n.chars().count() <= crate::MAX_LABEL_CHARS),
        )
    }

    pub fn request_kind(&self) -> &'static str {
        match self {
            Self::PendingStatus(_)
            | Self::PendingCancel(_)
            | Self::PendingFind(_)
            | Self::ManagedPending { .. } => self.purpose(),
            _ => "auth",
        }
    }

    fn purpose(&self) -> &'static str {
        match self {
            Self::Creator => "creator",
            Self::Open | Self::ManagedOpen { .. } => "open",
            Self::Bot | Self::ManagedBot { .. } => "bot",
            Self::Initialize { .. } => "initialize",
            Self::Join { .. } | Self::ManagedJoin { .. } => "join",
            Self::AddDevice { .. } => "device.add",
            Self::PendingStatus(_) => "pending.status",
            Self::PendingCancel(_) => "pending.cancel",
            Self::PendingFind(_) => "pending.find",
            Self::ManagedPending { cancel: false, .. } => "pending.status",
            Self::ManagedPending { cancel: true, .. } => "pending.cancel",
            Self::TicketChallenge { .. } => "ticket.challenge",
            Self::DeviceTicket(_) => "device.ticket",
            Self::AccountOpen(_) => "account.open",
            Self::RevokeStatement(_) => "revoke.statement",
        }
    }
    /// The digest a `device.ticket` or `account.open` signs for a list that
    /// follows in `list.part` frames.
    pub fn list_digest(&self) -> Option<[u8; 32]> {
        match self {
            Self::DeviceTicket(r) => r.list_digest,
            Self::AccountOpen(r) => r.list_digest,
            _ => None,
        }
    }
    /// The account-device fields a login carries, signed by digest.
    fn account_payload(&self) -> Option<Vec<u8>> {
        match self {
            Self::TicketChallenge { member, ticket } => {
                Some(account::challenge_payload(member, ticket))
            }
            Self::DeviceTicket(r) => Some(r.encode()),
            Self::AccountOpen(r) => Some(r.encode()),
            Self::RevokeStatement(r) => Some(r.encode()),
            _ => None,
        }
    }
    fn record(&self, c: &Challenge, g: Option<Id>, id: Id, k: PublicKey) -> Vec<u8> {
        let mut m = vec![
            (1, text("mousse-spaces-auth-v1")),
            (2, Uint(1)),
            (3, text(self.purpose())),
            (4, bytes(&c.nonce)),
            (5, bytes(&c.client)),
            (7, key(k)),
            (8, bytes(&id)),
        ];
        if let Some(g) = g {
            m.push((6, bytes(&g)))
        }
        if let Self::Join { invite, display }
        | Self::ManagedJoin {
            invite, display, ..
        } = self
        {
            m.extend([(10, bytes(invite)), (11, text(display))])
        }
        if let Self::PendingStatus(pending)
        | Self::PendingCancel(pending)
        | Self::ManagedPending { id: pending, .. } = self
        {
            m.push((12, bytes(pending)))
        }
        if let Self::PendingFind(invite) = self {
            m.push((17, bytes(invite)))
        }
        if let Self::AddDevice { member } = self {
            m.push((18, bytes(member)))
        }
        if let Self::ManagedPending { pass, .. } = self {
            m.push((13, bytes(&Sha256::digest(pass))))
        }
        if let Self::ManagedOpen { pass }
        | Self::ManagedBot { pass }
        | Self::Initialize { pass, .. }
        | Self::ManagedJoin { pass, .. } = self
        {
            m.push((13, bytes(&Sha256::digest(pass))))
        }
        if let Self::Initialize {
            op, name, display, ..
        } = self
        {
            m.extend([(14, bytes(op)), (15, text(name)), (16, text(display))])
        }
        if let Some(payload) = self.account_payload() {
            m.push((19, bytes(&Sha256::digest(payload))))
        }
        pack(m)
    }
    pub fn body(&self, c: &Challenge, g: Option<Id>, id: Id, k: &SoftwareKey) -> Vec<u8> {
        let proof = sign(self.record(c, g, id, k.public_key()), k);
        self.proof_body(k.public_key(), proof)
    }
    /// Sign any login proof (including managed `open`, `initialize`, `join`,
    /// and `pending`) through a [`SpaceSigner`] instead of a raw key.
    pub fn body_with_signer(
        &self,
        c: &Challenge,
        g: Option<Id>,
        id: Id,
        k: &(impl SpaceSigner + ?Sized),
    ) -> Result<Vec<u8>> {
        let public = k.public_key();
        let record = self.record(c, g, id, public);
        let proof = signer::envelope(k, public, g.unwrap_or([0; 16]), Purpose::Open, record)?;
        Ok(self.proof_body(public, proof))
    }
    pub fn open_body(
        c: &Challenge,
        group: Id,
        id: Id,
        k: &(impl SpaceSigner + ?Sized),
    ) -> Result<Vec<u8>> {
        let public = k.public_key();
        let record = Self::Open.record(c, Some(group), id, public);
        let proof = signer::envelope(k, public, group, Purpose::Open, record)?;
        Ok(Self::Open.proof_body(public, proof))
    }
    fn proof_body(&self, public: PublicKey, proof: Vec<u8>) -> Vec<u8> {
        let mut m = vec![
            (1, text(self.purpose())),
            (2, key(public)),
            (3, Bytes(proof)),
        ];
        if let Self::Join { invite, display }
        | Self::ManagedJoin {
            invite, display, ..
        } = self
        {
            m.extend([(6, bytes(invite)), (7, text(display))])
        }
        if let Self::PendingStatus(pending)
        | Self::PendingCancel(pending)
        | Self::ManagedPending { id: pending, .. } = self
        {
            m.push((8, bytes(pending)))
        }
        if let Self::PendingFind(invite) = self {
            m.push((13, bytes(invite)))
        }
        if let Self::AddDevice { member } = self {
            m.push((14, bytes(member)))
        }
        if let Self::ManagedPending { pass, .. } = self {
            m.push((9, bytes(pass)))
        }
        if let Self::ManagedOpen { pass }
        | Self::ManagedBot { pass }
        | Self::Initialize { pass, .. }
        | Self::ManagedJoin { pass, .. } = self
        {
            m.push((9, bytes(pass)))
        }
        if let Self::Initialize {
            op, name, display, ..
        } = self
        {
            m.extend([(10, bytes(op)), (11, text(name)), (12, text(display))])
        }
        if let Some(payload) = self.account_payload() {
            m.push((15, Bytes(payload)))
        }
        pack(m)
    }
}
pub struct Proof {
    login: Login,
    actor: PublicKey,
    group: Option<Id>,
}
impl Proof {
    pub fn verify(frame: &Frame, c: Challenge, now: u64) -> Result<Self> {
        ensure(now < c.expires)?;
        let mut f = Fields::decode(&frame.body)?;
        let login = match (f.text(1)?.as_str(), frame.group) {
            ("creator", None) => Login::Creator,
            ("open", Some(_)) => match f.optional(9) {
                None => Login::Open,
                Some(Bytes(pass)) => Login::ManagedOpen { pass },
                Some(_) => return Err(Invalid),
            },
            ("initialize", Some(_)) => Login::Initialize {
                pass: f.bytes(9)?,
                op: f.fixed(10)?,
                name: shown(&mut f, 11)?,
                display: shown(&mut f, 12)?,
            },
            ("bot", Some(_)) => match f.optional(9) {
                None => Login::Bot,
                Some(Bytes(pass)) => Login::ManagedBot { pass },
                Some(_) => return Err(Invalid),
            },
            ("pending.find", Some(_)) => Login::PendingFind(f.fixed(13)?),
            ("device.add", Some(_)) => Login::AddDevice {
                member: f.fixed(14)?,
            },
            ("ticket.challenge", Some(_)) => {
                let (member, ticket) = account::read_challenge_payload(&f.bytes(15)?)?;
                Login::TicketChallenge { member, ticket }
            }
            ("device.ticket", Some(_)) => {
                Login::DeviceTicket(account::Redeem::decode(&f.bytes(15)?)?)
            }
            ("account.open", Some(_)) => {
                Login::AccountOpen(account::Refresh::decode(&f.bytes(15)?)?)
            }
            ("revoke.statement", Some(_)) => {
                Login::RevokeStatement(account::Revocation::decode(&f.bytes(15)?)?)
            }
            (kind @ ("pending.status" | "pending.cancel"), Some(_)) => {
                let id = f.fixed(8)?;
                let cancel = kind == "pending.cancel";
                match f.optional(9) {
                    None if cancel => Login::PendingCancel(id),
                    None => Login::PendingStatus(id),
                    Some(Bytes(pass)) => Login::ManagedPending { pass, id, cancel },
                    Some(_) => return Err(Invalid),
                }
            }
            ("join", Some(_)) => {
                let invite = f.fixed(6)?;
                let display = shown(&mut f, 7)?;
                match f.optional(9) {
                    None => Login::Join { invite, display },
                    Some(Bytes(pass)) => Login::ManagedJoin {
                        pass,
                        invite,
                        display,
                    },
                    Some(_) => return Err(Invalid),
                }
            }
            _ => return Err(Invalid),
        };
        ensure(frame.kind == login.request_kind())?;
        let actor = public(&mut f, 2)?;
        ensure(checked(&f.bytes(3)?, actor)? == login.record(&c, frame.group, frame.id, actor))?;
        f.finish()?;
        Ok(Self {
            login,
            actor,
            group: frame.group,
        })
    }
    pub fn login(&self) -> &Login {
        &self.login
    }
    /// Put the list a verified login named by digest in place, once its
    /// bytes match that digest; the login then reads as if sent inline.
    pub fn attach_list(&mut self, list: Vec<u8>) -> Result<()> {
        let (slot, digest) = match &mut self.login {
            Login::DeviceTicket(r) => (&mut r.list, &mut r.list_digest),
            Login::AccountOpen(r) => (&mut r.list, &mut r.list_digest),
            _ => return Err(Invalid),
        };
        ensure(*digest == Some(account::list_digest(&list)))?;
        *slot = list;
        *digest = None;
        Ok(())
    }
    pub fn group(&self) -> Option<Id> {
        self.group
    }
    pub fn actor(&self) -> PublicKey {
        self.actor
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingState {
    Pending,
    Closed,
    Approved,
}

#[derive(Clone)]
pub struct Pending {
    pub id: Id,
    pub applicant: PublicKey,
    pub display: String,
    pub expires: u64,
}
impl Pending {
    pub fn comparison(&self, group: Id) -> [u8; 6] {
        let hash = Sha256::digest(pack(vec![
            (1, text("join")),
            (2, bytes(&group)),
            (3, bytes(&self.id)),
            (4, key(self.applicant)),
        ]));
        let mut out = [0; 6];
        out.copy_from_slice(&hash[..6]);
        out
    }
}

/// A new device waiting for another device of the same member.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceRequest {
    pub id: Id,
    pub applicant: PublicKey,
    pub expires: u64,
}
impl DeviceRequest {
    /// Compare on both devices before approving.
    pub fn comparison(&self, group: Id, member: Id) -> [u8; 6] {
        let hash = Sha256::digest(pack(vec![
            (1, text("device")),
            (2, bytes(&group)),
            (3, bytes(&member)),
            (4, bytes(&self.id)),
            (5, key(self.applicant)),
        ]));
        let mut out = [0; 6];
        out.copy_from_slice(&hash[..6]);
        out
    }
}

pub struct Owner {
    pub name: String,
    pub display: String,
    pub device: PublicKey,
    proof: Vec<u8>,
}
impl Owner {
    fn record(&self, op: Id) -> Vec<u8> {
        pack(vec![
            (1, text("mousse-spaces-owner-v1")),
            (2, bytes(&op)),
            (3, key(self.device)),
            (4, text(&self.name)),
            (5, text(&self.display)),
        ])
    }
    pub fn new(op: Id, name: String, display: String, device: &SoftwareKey) -> Self {
        let mut owner = Self {
            name,
            display,
            device: device.public_key(),
            proof: Vec::new(),
        };
        owner.proof = sign(owner.record(op), device);
        owner
    }
    pub fn intent(&self, op: Id) -> Hash {
        Sha256::digest(self.record(op)).into()
    }
}
/// The successor's consent to become owner, bound to one transfer operation.
#[derive(Debug, PartialEq)]
pub struct Acceptance {
    pub group: Id,
    pub op: Id,
    pub successor: Id,
    pub revision: u64,
    pub expires: u64,
}
impl Acceptance {
    fn record(&self) -> Vec<u8> {
        pack(vec![
            (1, text("mousse-spaces-accept-owner-v1")),
            (2, bytes(&self.group)),
            (3, bytes(&self.op)),
            (4, bytes(&self.successor)),
            (5, Uint(self.revision)),
            (6, Uint(self.expires)),
        ])
    }
    pub fn signed(&self, k: &SoftwareKey) -> Vec<u8> {
        sign(self.record(), k)
    }
    /// Sign with any enrolled device signer, such as a platform key.
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        signer::envelope(
            k,
            k.public_key(),
            self.group,
            Purpose::Command,
            self.record(),
        )
    }
    /// Check the signature of one candidate device key and decode the record.
    pub fn verify(raw: &[u8], k: PublicKey) -> Result<Self> {
        let mut f = Fields::decode(&checked(raw, k)?)?;
        ensure(f.text(1)? == "mousse-spaces-accept-owner-v1")?;
        let a = Self {
            group: f.fixed(2)?,
            op: f.fixed(3)?,
            successor: f.fixed(4)?,
            revision: count(&mut f, 5)?,
            expires: count(&mut f, 6)?,
        };
        f.finish()?;
        Ok(a)
    }
}
fn sorted_ids(ids: &[Id]) -> Value {
    if ids.is_sorted() {
        return crate::ids(ids);
    }
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    crate::ids(&sorted)
}

fn read_ids(f: &mut Fields, field: u64, limit: usize) -> Result<Vec<Id>> {
    let values = f.array(field)?;
    ensure(values.len() <= limit)?;
    let mut ids = Vec::with_capacity(values.len());
    for value in values {
        let Bytes(raw) = value else {
            return Err(Invalid);
        };
        let id: Id = raw.try_into().map_err(|_| Invalid)?;
        ensure(ids.last().is_none_or(|last| *last < id))?;
        ids.push(id);
    }
    Ok(ids)
}

pub enum Action {
    Create(Owner),
    Permissions {
        members_can_add_channels: bool,
        members_can_invite: bool,
    },
    Invite(u64),
    Withdraw(Id),
    Decide {
        pending: Pending,
        approve: bool,
    },
    Private(String),
    CreateChannel(Selection),
    UpdateChannel(Id, Selection),
    Revoke {
        member: Id,
        device: Id,
    },
    /// Approve a new key for the caller's own member.
    ApproveDevice {
        request: Id,
        applicant: PublicKey,
    },
    RemoveMember(Id),
    SetAdmin {
        member: Id,
        admin: bool,
    },
    Rename(String),
    AllowChannelCreation(bool),
    /// Bind a distinct bot key, owned by an active member, to that member's device.
    RegisterBot {
        name: String,
        key: PublicKey,
        owner: Id,
    },
    /// PENDING architecture review (D7): `bot.register` with key 4 set to 1.
    /// The signer's own personal bot; its kind is immutable. Key 3 must name
    /// the signer's member, so nobody registers a personal bot for another.
    RegisterPersonalBot {
        name: String,
        key: PublicKey,
    },
    /// PENDING architecture review (D7): `bot.withdraw`. Retires the
    /// signer's own personal bot while it is still waiting for approval, so
    /// it can never be approved. Its receipt proves it was never turned on.
    WithdrawPersonalBot(Id),
    /// The owner's consent to a bot a moderator registered for them.
    ApproveBot(Id),
    ApproveBotWithKey {
        bot: Id,
        key: PublicKey,
    },
    RemoveBot(Id),
    /// `bot.look`: update a bot's shared appearance token (owner only).
    SetBotLook {
        bot: Id,
        look: String,
    },
    TransferOwner {
        successor: Id,
        acceptance: Vec<u8>,
    },
    DeleteGroup,
    /// `policy.set`: message retention in days, zero for none.
    SetRetention(u64),
    SetPosting {
        channel: Id,
        admins_only: bool,
    },
    /// Personal; the reply carries `(muted)` instead of a revision.
    Mute {
        channel: Id,
        muted: bool,
    },
    /// `role.save`: create or replace a role.
    SaveRole {
        role: Id,
        name: String,
        members: Vec<Id>,
    },
    /// `role.remove`.
    RemoveRole(Id),
    /// `bot.right`: who may ask a bot for an answer.
    SetAnswerRight {
        bot: Id,
        right: crate::rights::AnswerRight,
    },
    /// `personal.rights.version`: the owner's rights version of their
    /// personal bot, raised on every narrowing or change. It ends every
    /// answer authorization made under an earlier one (`wire::answer`).
    /// PENDING REVIEW (D2/D3).
    PersonalRightsVersion {
        bot: Id,
        version: u64,
    },
    /// `bot.limits.set` ([`bot_limits`]): the caller's own bots' limits at
    /// their limits version `expected`. Personal; the reply carries
    /// `(version)` instead of a revision.
    SetBotLimits {
        expected: u64,
        limits: Vec<crate::rights::BotLimit>,
    },
}
impl Action {
    fn parts(&self, actor: Id) -> (&'static str, Vec<u8>) {
        match self {
            Self::Create(o) => (
                "create",
                pack(vec![
                    (1, text(&o.name)),
                    (2, text(&o.display)),
                    (3, key(o.device)),
                    (4, bytes(&o.proof)),
                ]),
            ),
            Self::Permissions {
                members_can_add_channels,
                members_can_invite,
            } => (
                "group.permissions",
                pack(vec![
                    (1, Uint(u64::from(*members_can_add_channels))),
                    (2, Uint(u64::from(*members_can_invite))),
                ]),
            ),
            Self::Invite(t) => ("invite.issue", pack(vec![(1, text("join")), (2, Uint(*t))])),
            Self::Withdraw(id) => ("invite.revoke", pack(vec![(1, bytes(id))])),
            Self::Decide {
                pending: p,
                approve,
            } => (
                "pending.decide",
                pack(vec![
                    (1, bytes(&p.id)),
                    (2, text("join")),
                    (4, key(p.applicant)),
                    (5, Uint(u64::from(*approve))),
                    (6, Uint(p.expires)),
                ]),
            ),
            Self::Private(n) => (
                "channel.create",
                pack(vec![
                    (1, text(n)),
                    (2, Array(vec![bytes(&actor)])),
                    (3, Array(vec![])),
                ]),
            ),
            Self::CreateChannel(s) => (
                "channel.create",
                pack(vec![
                    (1, text(&s.name)),
                    (2, sorted_ids(&s.members)),
                    (3, sorted_ids(&s.bots)),
                ]),
            ),
            Self::UpdateChannel(channel, s) => (
                "channel.update",
                pack(vec![
                    (1, bytes(channel)),
                    (2, text(&s.name)),
                    (3, sorted_ids(&s.members)),
                    (4, sorted_ids(&s.bots)),
                ]),
            ),
            Self::Revoke { member, device } => (
                "device.revoke",
                pack(vec![(1, bytes(member)), (2, bytes(device))]),
            ),
            Self::ApproveDevice { request, applicant } => (
                "device.approve",
                pack(vec![(1, bytes(request)), (2, key(*applicant))]),
            ),
            Self::RemoveMember(member) => ("member.remove", pack(vec![(1, bytes(member))])),
            Self::SetAdmin { member, admin } => (
                "member.role",
                pack(vec![
                    (1, bytes(member)),
                    (2, text(if *admin { "admin" } else { "member" })),
                ]),
            ),
            Self::Rename(n) => ("group.rename", pack(vec![(1, text(n))])),
            Self::AllowChannelCreation(v) => (
                "group.channel_creation",
                pack(vec![(1, Uint(u64::from(*v)))]),
            ),
            Self::RegisterBot {
                name,
                key: k,
                owner,
            } => (
                "bot.register",
                pack(vec![(1, text(name)), (2, key(*k)), (3, bytes(owner))]),
            ),
            Self::RegisterPersonalBot { name, key: k } => (
                "bot.register",
                pack(vec![
                    (1, text(name)),
                    (2, key(*k)),
                    (3, bytes(&actor)),
                    (4, Uint(1)),
                ]),
            ),
            Self::ApproveBot(bot) => ("bot.approve", pack(vec![(1, bytes(bot))])),
            Self::WithdrawPersonalBot(bot) => ("bot.withdraw", pack(vec![(1, bytes(bot))])),
            Self::ApproveBotWithKey { bot, key: k } => {
                ("bot.approve", pack(vec![(1, bytes(bot)), (2, key(*k))]))
            }
            Self::RemoveBot(bot) => ("bot.remove", pack(vec![(1, bytes(bot))])),
            Self::SetBotLook { bot, look } => {
                ("bot.look", pack(vec![(1, bytes(bot)), (2, text(look))]))
            }
            Self::TransferOwner {
                successor,
                acceptance,
            } => (
                "owner.transfer",
                pack(vec![(1, bytes(successor)), (2, bytes(acceptance))]),
            ),
            Self::DeleteGroup => ("group.delete", pack(vec![])),
            Self::SetRetention(days) => ("policy.set", pack(vec![(1, Uint(*days))])),
            Self::SetPosting {
                channel,
                admins_only,
            } => (
                "channel.posting",
                pack(vec![
                    (1, bytes(channel)),
                    (2, Uint(u64::from(*admins_only))),
                ]),
            ),
            Self::Mute { channel, muted } => (
                "channel.mute",
                pack(vec![(1, bytes(channel)), (2, Uint(u64::from(*muted)))]),
            ),
            Self::SaveRole {
                role,
                name,
                members,
            } => (
                "role.save",
                pack(vec![
                    (1, bytes(role)),
                    (2, text(name)),
                    (3, sorted_ids(members)),
                ]),
            ),
            Self::RemoveRole(role) => ("role.remove", pack(vec![(1, bytes(role))])),
            Self::PersonalRightsVersion { bot, version } => (
                "personal.rights.version",
                pack(vec![(1, bytes(bot)), (2, Uint(*version))]),
            ),
            Self::SetBotLimits { expected, limits } => (
                "bot.limits.set",
                pack(vec![(1, Uint(*expected)), (2, bot_limits::value(limits))]),
            ),
            Self::SetAnswerRight { bot, right } => (
                "bot.right",
                pack(vec![
                    (1, bytes(bot)),
                    (2, text("answer")),
                    (3, Uint(u64::from(right.everyone))),
                    (4, sorted_ids(&right.roles)),
                    (5, sorted_ids(&right.people)),
                ]),
            ),
        }
    }
    fn parse(
        verb: &str,
        payload: &[u8],
        op: Id,
        actor: PublicKey,
        member: Option<Id>,
    ) -> Result<Self> {
        let mut p = Fields::decode(payload)?;
        let action = match verb {
            "create" if member.is_none() => {
                let o = Owner {
                    name: shown(&mut p, 1)?,
                    display: shown(&mut p, 2)?,
                    device: public(&mut p, 3)?,
                    proof: p.bytes(4)?,
                };
                ensure(o.device != actor && checked(&o.proof, o.device)? == o.record(op))?;
                Self::Create(o)
            }
            _ if member.is_none() => return Err(Invalid),
            "group.permissions" => Self::Permissions {
                members_can_add_channels: flag(&mut p, 1)?,
                members_can_invite: flag(&mut p, 2)?,
            },
            "invite.issue" => {
                ensure(p.text(1)? == "join")?;
                Self::Invite(count(&mut p, 2)?)
            }
            "invite.revoke" => Self::Withdraw(p.fixed(1)?),
            "pending.decide" => {
                ensure(p.text(2)? == "join")?;
                let pending = Pending {
                    id: p.fixed(1)?,
                    applicant: public(&mut p, 4)?,
                    display: String::new(),
                    expires: count(&mut p, 6)?,
                };
                Self::Decide {
                    pending,
                    approve: flag(&mut p, 5)?,
                }
            }
            "channel.create" | "channel.update" => {
                let caller = member.ok_or(Invalid)?;
                let update = verb == "channel.update";
                let first = if update { 2 } else { 1 };
                // The store validates the name after authorizing the mutation.
                // The frame, or the server's room for its parts, bounds both lists.
                let selection = Selection {
                    name: p.text(first)?,
                    members: read_ids(&mut p, first + 1, usize::MAX)?,
                    bots: read_ids(&mut p, first + 2, usize::MAX)?,
                };
                ensure(selection.members.contains(&caller))?;
                if update {
                    Self::UpdateChannel(p.fixed(1)?, selection)
                } else if selection.members == [caller] && selection.bots.is_empty() {
                    Self::Private(selection.name)
                } else {
                    Self::CreateChannel(selection)
                }
            }
            "device.revoke" => Self::Revoke {
                member: p.fixed(1)?,
                device: p.fixed(2)?,
            },
            "device.approve" => Self::ApproveDevice {
                request: p.fixed(1)?,
                applicant: public(&mut p, 2)?,
            },
            "member.remove" => Self::RemoveMember(p.fixed(1)?),
            // Owner transfer is not a role change; only these two roles are accepted.
            "member.role" => Self::SetAdmin {
                member: p.fixed(1)?,
                admin: match p.text(2)?.as_str() {
                    "admin" => true,
                    "member" => false,
                    _ => return Err(Invalid),
                },
            },
            // The store validates the name after authorizing the mutation.
            "group.rename" => Self::Rename(p.text(1)?),
            "group.channel_creation" => Self::AllowChannelCreation(flag(&mut p, 1)?),
            // The store validates the name after authorizing the mutation.
            // Key 4 is the bot's signed, immutable kind: absent is a Group bot,
            // 1 is the signer's personal bot, anything else is refused.
            "bot.register" => {
                let name = p.text(1)?;
                let key = public(&mut p, 2)?;
                let owner = p.fixed(3)?;
                match p.optional(4) {
                    None => Self::RegisterBot { name, key, owner },
                    Some(Uint(1)) if member == Some(owner) => {
                        Self::RegisterPersonalBot { name, key }
                    }
                    Some(_) => return Err(Invalid),
                }
            }
            "bot.approve" => {
                let bot = p.fixed(1)?;
                match optional_public(&mut p, 2)? {
                    Some(key) => Self::ApproveBotWithKey { bot, key },
                    None => Self::ApproveBot(bot),
                }
            }
            "bot.remove" => Self::RemoveBot(p.fixed(1)?),
            "bot.withdraw" => Self::WithdrawPersonalBot(p.fixed(1)?),
            "bot.look" => {
                let bot = p.fixed(1)?;
                let look = p.text(2)?;
                ensure(crate::valid_bot_look(&look))?;
                Self::SetBotLook { bot, look }
            }
            // The store checks the successor's device signature at commit.
            "owner.transfer" => {
                let successor = p.fixed(1)?;
                let acceptance = p.bytes(2)?;
                ensure(successor != member.ok_or(Invalid)? && acceptance.len() <= 1024)?;
                Self::TransferOwner {
                    successor,
                    acceptance,
                }
            }
            "group.delete" => Self::DeleteGroup,
            "policy.set" => Self::SetRetention(count(&mut p, 1)?),
            "channel.posting" => Self::SetPosting {
                channel: p.fixed(1)?,
                admins_only: flag(&mut p, 2)?,
            },
            "channel.mute" => Self::Mute {
                channel: p.fixed(1)?,
                muted: flag(&mut p, 2)?,
            },
            // The store validates the name after authorizing the mutation.
            "role.save" => Self::SaveRole {
                role: p.fixed(1)?,
                name: p.text(2)?,
                members: read_ids(&mut p, 3, crate::rights::MAX_NAMED)?,
            },
            "role.remove" => Self::RemoveRole(p.fixed(1)?),
            "bot.limits.set" => Self::SetBotLimits {
                expected: count(&mut p, 1)?,
                limits: bot_limits::read(&mut p, 2, crate::rights::MAX_LIMITS)?,
            },
            "personal.rights.version" => Self::PersonalRightsVersion {
                bot: p.fixed(1)?,
                version: count(&mut p, 2)?,
            },
            "bot.right" => {
                let bot = p.fixed(1)?;
                // The only ability a Group bot's right covers so far.
                ensure(p.text(2)? == "answer")?;
                Self::SetAnswerRight {
                    bot,
                    right: crate::rights::AnswerRight {
                        everyone: flag(&mut p, 3)?,
                        roles: read_ids(&mut p, 4, crate::rights::MAX_ROLES)?,
                        people: read_ids(&mut p, 5, crate::rights::MAX_NAMED)?,
                    },
                }
            }
            _ => return Err(Invalid),
        };
        p.finish()?;
        Ok(action)
    }
}
pub struct Mutation {
    pub op: Id,
    pub revision: Option<u64>,
    pub action: Action,
}
impl Mutation {
    pub fn signed(
        &self,
        k: &SoftwareKey,
        g: Option<Id>,
        member: Option<Id>,
        expires: u64,
    ) -> Vec<u8> {
        let (verb, payload) = self.action.parts(member.unwrap_or_default());
        let mut m = vec![
            (1, text("mousse-spaces-command-v1")),
            (2, Uint(1)),
            (4, bytes(&self.op)),
            (5, key(k.public_key())),
            (6, text(verb)),
            (7, Bytes(payload)),
            (9, Uint(expires)),
        ];
        if let Some(g) = g {
            m.push((3, bytes(&g)))
        }
        if let Some(r) = self.revision {
            m.push((8, Uint(r)))
        }
        sign(pack(m), k)
    }
    /// Sign a Group command with an enrolled signer. Same bytes as `signed`.
    pub fn signed_with(
        &self,
        k: &(impl SpaceSigner + ?Sized),
        g: Id,
        member: Id,
        expires: u64,
    ) -> Result<Vec<u8>> {
        let public = k.public_key();
        let (verb, payload) = self.action.parts(member);
        let mut m = vec![
            (1, text("mousse-spaces-command-v1")),
            (2, Uint(1)),
            (4, bytes(&self.op)),
            (5, key(public)),
            (6, text(verb)),
            (7, Bytes(payload)),
            (9, Uint(expires)),
            (3, bytes(&g)),
        ];
        if let Some(r) = self.revision {
            m.push((8, Uint(r)))
        }
        signer::envelope(k, public, g, Purpose::Command, pack(m))
    }
    pub fn verify(
        raw: &[u8],
        actor: PublicKey,
        g: Option<Id>,
        member: Option<Id>,
        now: u64,
    ) -> Result<Self> {
        let (command, expires) = Self::verify_record(raw, actor, g, member)?;
        ensure(now < expires && expires <= now.saturating_add(300000))?;
        Ok(command)
    }
    /// Verify identity and intent for a saved record. This does not check
    /// freshness and must never authorize a write. Use verify for execution.
    pub fn verify_record(
        raw: &[u8],
        actor: PublicKey,
        g: Option<Id>,
        member: Option<Id>,
    ) -> Result<(Self, u64)> {
        let mut f = Fields::decode(&checked(raw, actor)?)?;
        ensure(
            f.text(1)? == "mousse-spaces-command-v1"
                && f.uint(2)? == 1
                && optional_id(&mut f, 3)? == g
                && public(&mut f, 5)? == actor
                && g.is_some() == member.is_some(),
        )?;
        let op = f.fixed(4)?;
        let expires = count(&mut f, 9)?;
        let revision = if g.is_some() {
            Some(count(&mut f, 8)?)
        } else {
            None
        };
        // Only a channel's access list grows with the Group.
        let verb = f.text(6)?;
        ensure(raw.len() <= CONTROL || matches!(&*verb, "channel.create" | "channel.update"))?;
        let action = Action::parse(&verb, &f.bytes(7)?, op, actor, member)?;
        f.finish()?;
        Ok((
            Self {
                op,
                revision,
                action,
            },
            expires,
        ))
    }
}

pub struct Message {
    pub group: Id,
    pub channel: Id,
    pub id: Id,
    pub member: Id,
    pub author: PublicKey,
    pub created: u64,
    pub text: String,
}
impl Message {
    pub fn signed(&self, k: &SoftwareKey) -> Result<Vec<u8>> {
        self.signed_with(k)
    }
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(
            self.author == k.public_key()
                && self.created <= MAX
                && !self.text.trim().is_empty()
                && self.text.len() <= MESSAGE,
        )?;
        signer::envelope(
            k,
            self.author,
            self.group,
            Purpose::Message,
            pack(vec![
                (1, text("mousse-spaces-message-v1")),
                (2, Uint(1)),
                (3, bytes(&self.group)),
                (4, bytes(&self.channel)),
                (5, bytes(&self.id)),
                (6, bytes(&self.member)),
                (7, key(self.author)),
                (8, Uint(self.created)),
                (9, text("text")),
                (10, text(&self.text)),
                (11, Array(vec![])),
            ]),
        )
    }
    pub fn verify(raw: &[u8]) -> Result<(Self, Hash)> {
        ensure(raw.len() <= MESSAGE + 512)?;
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(
            f.text(1)? == "mousse-spaces-message-v1"
                && f.uint(2)? == 1
                && f.text(9)? == "text"
                && f.array(11)?.is_empty(),
        )?;
        let m = Self {
            group: f.fixed(3)?,
            channel: f.fixed(4)?,
            id: f.fixed(5)?,
            member: f.fixed(6)?,
            author: public(&mut f, 7)?,
            created: count(&mut f, 8)?,
            text: f.text(10)?,
        };
        f.finish()?;
        ensure(
            !m.text.trim().is_empty() && m.text.len() <= MESSAGE && env.verify(&m.author).is_ok(),
        )?;
        Ok((m, Sha256::digest(env.record).into()))
    }
}

/// Most bots one message can mention when this client writes it. Readers
/// accept more ([`Meta::verify`]); servers admit at most [`legacy::MENTIONS`].
pub const MAX_MENTIONS: usize = 32;
/// Largest signed annotation this client writes. A `send` frame carries one
/// message envelope (at most `MESSAGE + 512`) and one annotation, so its cap
/// is `MESSAGE + 2048`.
pub const META: usize = 1024;

/// Bot fields for one message, signed by the message's author as a separate
/// record. The message itself keeps the original text layout so clients from
/// before bots still verify it; they ignore the annotation.
#[derive(Clone, Debug, PartialEq)]
pub struct Meta {
    pub group: Id,
    pub channel: Id,
    pub message: Id,
    /// SHA-256 of the message record this annotation belongs to.
    pub digest: Hash,
    pub author: PublicKey,
    /// Bots mentioned, strictly increasing. Only a person's mention invokes a bot.
    pub mentions: Vec<Id>,
    /// Set when this registered bot wrote the message; `member` is its owner.
    pub bot: Option<Id>,
}
impl Meta {
    /// Annotate a signed message with mentions and, for a bot's reply, its bot ID.
    pub fn for_message(signed: &[u8], mentions: Vec<Id>, bot: Option<Id>) -> Result<Self> {
        let (m, digest) = Message::verify(signed)?;
        Ok(Self {
            group: m.group,
            channel: m.channel,
            message: m.id,
            digest,
            author: m.author,
            mentions,
            bot,
        })
    }
    pub fn signed_with(&self, k: &(impl SpaceSigner + ?Sized)) -> Result<Vec<u8>> {
        ensure(
            self.author == k.public_key()
                && self.mentions.len() <= MAX_MENTIONS
                && self.mentions.windows(2).all(|w| w[0] < w[1]),
        )?;
        let mut fields = vec![
            (1, text("mousse-spaces-message-meta-v1")),
            (2, Uint(1)),
            (3, bytes(&self.group)),
            (4, bytes(&self.channel)),
            (5, bytes(&self.message)),
            (6, bytes(&self.digest)),
            (7, key(self.author)),
            (8, crate::ids(&self.mentions)),
        ];
        if let Some(bot) = self.bot {
            fields.push((9, bytes(&bot)));
        }
        let signed = signer::envelope(k, self.author, self.group, Purpose::Message, pack(fields))?;
        ensure(signed.len() <= META)?;
        Ok(signed)
    }
    /// Verify an annotation against the message it claims to describe. A
    /// reader's bound is the frame the annotation arrived in, not a mention
    /// count; a server admits one only through [`legacy::meta`].
    pub fn verify(raw: &[u8], message: &Message, digest: Hash) -> Result<Self> {
        let env = SignedEnvelope::decode(raw).map_err(|_| Invalid)?;
        let mut f = Fields::decode(&env.record)?;
        ensure(f.text(1)? == "mousse-spaces-message-meta-v1" && f.uint(2)? == 1)?;
        let meta = Self {
            group: f.fixed(3)?,
            channel: f.fixed(4)?,
            message: f.fixed(5)?,
            digest: f.fixed(6)?,
            author: public(&mut f, 7)?,
            mentions: read_ids(&mut f, 8, usize::MAX)?,
            bot: optional_id(&mut f, 9)?,
        };
        f.finish()?;
        ensure(
            meta.group == message.group
                && meta.channel == message.channel
                && meta.message == message.id
                && meta.digest == digest
                && meta.author == message.author
                && env.verify(&meta.author).is_ok(),
        )?;
        Ok(meta)
    }
}

#[cfg(test)]
mod channel_tests;
#[cfg(test)]
mod management_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// A `send` frame of exactly [`SEND`] encoded bytes passes the sender's
    /// check and a server's decoder; one byte more fails both, whatever it
    /// carries.
    #[test]
    fn a_send_frame_just_over_the_bound_is_refused() {
        let group = [7; 16];
        let frame = |n: usize| Frame {
            kind: "send".into(),
            id: [1; 16],
            group: Some(group),
            body: vec![0; n],
        };
        let n = (0..SEND)
            .rev()
            .find(|n| frame(*n).encode().len() == SEND)
            .unwrap();
        let bound = send_bound(false);
        assert_eq!(bound, SEND);
        assert!(send_fits(group, &frame(n).body, bound));
        assert!(Frame::decode_with(&frame(n).encode(), bound).is_ok());
        assert_eq!(frame(n + 1).encode().len(), SEND + 1);
        assert!(!send_fits(group, &frame(n + 1).body, bound));
        assert!(Frame::decode_with(&frame(n + 1).encode(), bound).is_err());
        assert!(Frame::decode(&frame(n + 1).encode()).is_err());
        // A session's wider bound applies to `send` only; events keep SEND.
        assert!(Frame::decode_with(&frame(n + 1).encode(), send_bound(true)).is_ok());
        let event = Frame {
            kind: "event".into(),
            ..frame(n + 2)
        };
        assert!(event.encode().len() > SEND);
        assert!(Frame::decode_with(&event.encode(), send_bound(true)).is_err());
    }

    #[test]
    fn a_challenge_is_accepted_from_a_server_whose_clock_runs_ahead() {
        let server = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let now = 1_800_000_000_000;
        let signed = |expires| {
            Challenge {
                client: [2; 32],
                nonce: [3; 32],
                expires,
            }
            .signed(&server)
        };
        // A server 91 ms ahead of the client: its one-minute expiry lies a
        // little past the client's own `now + 60 s`.
        assert!(
            Challenge::verify(&signed(now + 60_091), server.public_key(), [2; 32], now).is_ok()
        );
        assert!(Challenge::verify(
            &signed(now + CHALLENGE_MAX_MS),
            server.public_key(),
            [2; 32],
            now
        )
        .is_ok());
        // Far too long, already expired, or for another client: refused.
        assert!(Challenge::verify(
            &signed(now + CHALLENGE_MAX_MS + 1),
            server.public_key(),
            [2; 32],
            now
        )
        .is_err());
        assert!(Challenge::verify(&signed(now), server.public_key(), [2; 32], now).is_err());
        assert!(
            Challenge::verify(&signed(now + 60_000), server.public_key(), [9; 32], now).is_err()
        );
    }

    #[test]
    fn the_largest_message_and_annotation_fit_one_send_frame() {
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let message = Message {
            group: [2; 16],
            channel: [3; 16],
            id: [4; 16],
            member: [5; 16],
            author: k.public_key(),
            created: MAX,
            text: "x".repeat(MESSAGE),
        };
        let signed = message.signed(&k).unwrap();
        let mentions = (0..MAX_MENTIONS as u8).map(|n| [n; 16]).collect();
        let meta = Meta::for_message(&signed, mentions, Some([255; 16])).unwrap();
        let annotation = meta.signed_with(&k).unwrap();
        let (_, digest) = Message::verify(&signed).unwrap();
        assert_eq!(Meta::verify(&annotation, &message, digest).unwrap(), meta);
        let frame = Frame {
            kind: "send".into(),
            id: [6; 16],
            group: Some([2; 16]),
            body: pack(vec![(1, Bytes(signed)), (2, Bytes(annotation.clone()))]),
        }
        .encode();
        assert!(frame.len() <= MESSAGE + 2048);
        assert!(Frame::decode(&frame).is_ok());
        // An annotation never transfers to another message.
        let other = Message {
            id: [7; 16],
            text: "y".into(),
            ..message
        };
        let (_, digest) = Message::verify(&other.signed(&k).unwrap()).unwrap();
        assert!(Meta::verify(&annotation, &other, digest).is_err());
        let too_many = Meta {
            mentions: (0..=MAX_MENTIONS as u8).map(|n| [n; 16]).collect(),
            ..meta
        };
        assert!(too_many.signed_with(&k).is_err());
    }
    /// An annotation with these mention values, signed by `k` but without the
    /// writer's bounds.
    fn raw_annotation(k: &SoftwareKey, m: &Message, digest: Hash, mentions: Vec<Value>) -> Vec<u8> {
        let fields = vec![
            (1, text("mousse-spaces-message-meta-v1")),
            (2, Uint(1)),
            (3, bytes(&m.group)),
            (4, bytes(&m.channel)),
            (5, bytes(&m.id)),
            (6, bytes(&digest)),
            (7, key(m.author)),
            (8, Array(mentions)),
        ];
        signer::envelope(k, k.public_key(), m.group, Purpose::Message, pack(fields)).unwrap()
    }
    fn mention_values(count: usize) -> Vec<Value> {
        (0..count as u16)
            .map(|n| {
                let mut id = [0; 16];
                id[..2].copy_from_slice(&n.to_be_bytes());
                Bytes(id.to_vec())
            })
            .collect()
    }

    #[test]
    fn readers_accept_any_mention_count_and_servers_admit_the_old_bounds() {
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let message = Message {
            group: [2; 16],
            channel: [3; 16],
            id: [4; 16],
            member: [5; 16],
            author: k.public_key(),
            created: 1,
            text: "hi".into(),
        };
        let (_, digest) = Message::verify(&message.signed(&k).unwrap()).unwrap();
        let at = |count| raw_annotation(&k, &message, digest, mention_values(count));
        // The old cap is still what a server admits, and what this client writes.
        let max = at(legacy::MENTIONS);
        assert_eq!(
            Meta::verify(&max, &message, digest).unwrap().mentions.len(),
            32
        );
        assert!(legacy::meta(&max, &message, digest).is_ok());
        // Old cap + 1, past 1,024 bytes, and 10 times the old cap: readers
        // accept them; admission refuses them with the old error.
        for count in [33, 64, 320] {
            let raw = at(count);
            assert_eq!(raw.len() <= legacy::META, count == 33);
            let meta = Meta::verify(&raw, &message, digest).unwrap();
            assert_eq!(meta.mentions.len(), count);
            assert!(matches!(legacy::meta(&raw, &message, digest), Err(Invalid)));
            assert!(meta.signed_with(&k).is_err());
        }
        // Malformed annotations stay refused by both, at any size.
        let id = |b: u8| Bytes(vec![b; 16]);
        let mut big = mention_values(40);
        big.push(id(0));
        let bad = [
            vec![id(2), id(1)],
            vec![id(1), id(1)],
            vec![Bytes(vec![1; 15])],
            vec![Text("x".into())],
            big,
        ];
        for mentions in bad {
            let raw = raw_annotation(&k, &message, digest, mentions);
            assert!(Meta::verify(&raw, &message, digest).is_err());
            assert!(legacy::meta(&raw, &message, digest).is_err());
        }
        let raw = at(320);
        assert!(Meta::verify(&raw, &message, [9; 32]).is_err());
        let other = SoftwareKey::from_secret_bytes(&[7; 32]).unwrap();
        let forged = SignedEnvelope {
            record: SignedEnvelope::decode(&raw).unwrap().record,
            signature: other.sign_raw(&SignedEnvelope::decode(&raw).unwrap().record),
        }
        .encode();
        assert!(Meta::verify(&forged, &message, digest).is_err());
        let mut cut = raw.clone();
        cut.pop();
        assert!(Meta::verify(&cut, &message, digest).is_err());
    }

    #[test]
    fn permissions_require_exact_flags_member_and_revision() {
        let device = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let actor = device.public_key();
        let member = Some([2; 16]);
        let group = Some([3; 16]);
        let op = [4; 16];
        let parse = |fields, who| Action::parse("group.permissions", &pack(fields), op, actor, who);
        assert!(parse(vec![(1, Uint(1)), (2, Uint(0))], None).is_err());
        for bad in [
            vec![(1, Uint(1))],
            vec![(2, Uint(0))],
            vec![(1, Uint(2)), (2, Uint(1))],
            vec![(1, Uint(0)), (2, text("true"))],
            vec![(1, Uint(1)), (2, Uint(0)), (3, Uint(1))],
        ] {
            assert!(parse(bad, member).is_err());
        }
        let signed = Mutation {
            op,
            revision: None,
            action: Action::Permissions {
                members_can_add_channels: false,
                members_can_invite: true,
            },
        }
        .signed(&device, group, member, 10);
        assert!(Mutation::verify(&signed, actor, group, member, 1).is_err());
    }

    #[test]
    fn a_bots_kind_is_only_absent_or_the_signers_own_personal_bot() {
        let device = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let actor = device.public_key();
        let bot = SoftwareKey::from_secret_bytes(&[5; 32])
            .unwrap()
            .public_key();
        let me = [2; 16];
        let parse = |fields| Action::parse("bot.register", &pack(fields), [4; 16], actor, Some(me));
        let base = |owner: Id| vec![(1, text("Mine")), (2, key(bot)), (3, bytes(&owner))];
        assert!(matches!(parse(base(me)), Ok(Action::RegisterBot { .. })));
        let with = |owner, kind| {
            let mut f = base(owner);
            f.push((4, kind));
            f
        };
        assert!(matches!(
            parse(with(me, Uint(1))),
            Ok(Action::RegisterPersonalBot { .. })
        ));
        // A personal bot for someone else, an explicit 0, or an unknown kind.
        assert!(parse(with([9; 16], Uint(1))).is_err());
        assert!(parse(with(me, Uint(0))).is_err());
        assert!(parse(with(me, Uint(2))).is_err());
        assert!(parse(with(me, text("personal"))).is_err());
        // The encoding round-trips through a signed command.
        let signed = Mutation {
            op: [4; 16],
            revision: Some(1),
            action: Action::RegisterPersonalBot {
                name: "Mine".into(),
                key: bot,
            },
        }
        .signed(&device, Some([3; 16]), Some(me), 10);
        let back = Mutation::verify(&signed, actor, Some([3; 16]), Some(me), 1).unwrap();
        assert!(matches!(back.action, Action::RegisterPersonalBot { .. }));
        // Verified as another member (a moderator's own device claiming Jo).
        assert!(Mutation::verify(&signed, actor, Some([3; 16]), Some([9; 16]), 1).is_err());
    }

    #[test]
    fn a_right_reads_kind_only_as_one() {
        let read = roles::RightRead {
            revision: 1,
            right: None,
            owner: [9; 16],
            allowed: None,
            personal: true,
            personal_version: Some(4),
        };
        let back = roles::RightRead::decode(Fields::decode(&read.encode()).unwrap()).unwrap();
        assert!(back.personal);
        assert_eq!(back.personal_version, Some(4));
        // A version without the personal kind is refused.
        let stray = pack(vec![(1, Uint(1)), (6, bytes(&[9; 16])), (9, Uint(4))]);
        assert!(roles::RightRead::decode(Fields::decode(&stray).unwrap()).is_err());
        let zero = pack(vec![(1, Uint(1)), (6, bytes(&[9; 16])), (8, Uint(0))]);
        assert!(roles::RightRead::decode(Fields::decode(&zero).unwrap()).is_err());
    }

    #[test]
    fn channel_name_policy_does_not_relax_payload_shape() {
        let actor = SoftwareKey::from_secret_bytes(&[1; 32])
            .unwrap()
            .public_key();
        let member = [2; 16];
        let parse = |fields| {
            Action::parse(
                "channel.create",
                &pack(fields),
                [3; 16],
                actor,
                Some(member),
            )
        };
        let roster = || Array(vec![bytes(&member)]);
        assert!(parse(vec![(1, Uint(0)), (2, roster()), (3, Array(vec![]))]).is_err());
        assert!(parse(vec![(1, text("")), (2, roster())]).is_err());
        assert!(parse(vec![
            (1, text("")),
            (2, roster()),
            (3, Array(vec![])),
            (4, Uint(1))
        ])
        .is_err());
    }

    #[test]
    fn an_action_within_the_old_limits_is_checked_only_on_its_names() {
        let long = "a".repeat(crate::MAX_LABEL_CHARS + 1);
        let ok = "a".repeat(crate::MAX_LABEL_CHARS);
        let selection = |name: &str| Selection {
            name: name.into(),
            members: vec![],
            bots: vec![],
        };
        let role = |name: &str| Action::SaveRole {
            role: [1; 16],
            name: name.into(),
            members: vec![],
        };
        for (n, (fits, action)) in [
            (true, Action::Rename(ok.clone())),
            (false, Action::Rename(long.clone())),
            (false, Action::Private(long.clone())),
            (false, Action::CreateChannel(selection(&long))),
            (false, Action::UpdateChannel([1; 16], selection(&long))),
            (true, Action::UpdateChannel([1; 16], selection(&ok))),
            (true, role(&"r".repeat(crate::rights::MAX_ROLE_NAME))),
            (false, role(&"r".repeat(crate::rights::MAX_ROLE_NAME + 1))),
            (true, Action::Invite(1)),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(action.within_name_limits().is_ok(), fits, "{n}");
        }
    }

    #[test]
    fn a_login_within_the_old_limits_is_checked_only_on_its_names() {
        let long = "j".repeat(crate::MAX_LABEL_CHARS + 1);
        let ok = "j".repeat(crate::MAX_LABEL_CHARS);
        let join = |display: &str| Login::Join {
            invite: [1; 16],
            display: display.into(),
        };
        let init = |name: &str, display: &str| Login::Initialize {
            pass: vec![],
            op: [1; 16],
            name: name.into(),
            display: display.into(),
        };
        assert!(join(&ok).within_name_limits().is_ok());
        assert!(join(&long).within_name_limits().is_err());
        let managed = Login::ManagedJoin {
            pass: vec![],
            invite: [1; 16],
            display: long.clone(),
        };
        assert!(managed.within_name_limits().is_err());
        assert!(init(&ok, &ok).within_name_limits().is_ok());
        assert!(init(&long, &ok).within_name_limits().is_err());
        assert!(init(&ok, &long).within_name_limits().is_err());
        assert!(Login::Open.within_name_limits().is_ok());
    }

    #[test]
    fn names_on_the_wire_take_any_length_within_the_byte_bound() {
        let field = |s: &str| Fields::decode(&pack(vec![(1, text(s))])).unwrap();
        let long = "a".repeat(crate::MAX_LABEL_CHARS + 1);
        assert_eq!(shown(&mut field(&long), 1).unwrap(), long);
        let widest = "🦀".repeat(crate::MAX_LABEL_BYTES / 4);
        assert_eq!(shown(&mut field(&widest), 1).unwrap(), widest);
        // Not trimmed, not NFC, empty, control characters or over the byte bound.
        for bad in [
            " a",
            "Cafe\u{301}",
            "",
            "a\u{1b}b",
            &"a".repeat(crate::MAX_LABEL_BYTES + 1),
        ] {
            assert!(shown(&mut field(bad), 1).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn applicant_proof_binds_id_and_operation_even_if_both_labels_are_rewritten() {
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let challenge = |n| Challenge {
            client: [1; 32],
            nonce: [n; 32],
            expires: 100,
        };
        let group = Some([2; 16]);
        let id = [3; 16];
        let login = Login::PendingStatus([4; 16]);
        let mut frame = Frame {
            kind: login.request_kind().into(),
            group,
            id,
            body: login.body(&challenge(1), group, id, &k),
        };
        assert!(Proof::verify(&frame, challenge(1), 1).is_ok());
        assert!(Proof::verify(&frame, challenge(2), 1).is_err());
        let signed = Fields::decode(&frame.body).unwrap().bytes(3).unwrap();
        for (purpose, pending) in [("pending.cancel", [4; 16]), ("pending.status", [5; 16])] {
            frame.kind = purpose.into();
            frame.body = pack(vec![
                (1, text(purpose)),
                (2, key(k.public_key())),
                (3, bytes(&signed)),
                (8, bytes(&pending)),
            ]);
            assert!(Proof::verify(&frame, challenge(1), 1).is_err());
        }
    }

    #[test]
    fn device_requests_bind_the_member() {
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let c = || Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 100,
        };
        let group = Some([3; 16]);
        let login = Login::AddDevice { member: [4; 16] };
        let mut frame = Frame {
            kind: login.request_kind().into(),
            id: [5; 16],
            group,
            body: login.body(&c(), group, [5; 16], &k),
        };
        let proof = Proof::verify(&frame, c(), 1).unwrap();
        assert!(matches!(proof.login(), Login::AddDevice { member } if *member == [4; 16]));
        let mut f = Fields::decode(&frame.body).unwrap();
        frame.body = pack(vec![
            (1, f.optional(1).unwrap()),
            (2, f.optional(2).unwrap()),
            (3, f.optional(3).unwrap()),
            (14, bytes(&[6; 16])),
        ]);
        assert!(Proof::verify(&frame, c(), 1).is_err());
        let approve = Action::ApproveDevice {
            request: [7; 16],
            applicant: k.public_key(),
        };
        let (verb, payload) = approve.parts([0; 16]);
        let parsed = Action::parse(verb, &payload, [8; 16], k.public_key(), Some([4; 16]));
        assert!(matches!(parsed, Ok(Action::ApproveDevice { request, .. }) if request == [7; 16]));
        assert!(Action::parse(verb, &payload, [8; 16], k.public_key(), None).is_err());
    }

    #[test]
    fn proofs_are_bound_to_socket_purpose_and_request() {
        let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let challenge = |n| Challenge {
            client: [1; 32],
            nonce: [n; 32],
            expires: 100,
        };
        let mut f = Frame {
            kind: "auth".into(),
            id: [2; 16],
            group: Some([3; 16]),
            body: Login::Open.body(&challenge(1), Some([3; 16]), [2; 16], &k),
        };
        assert!(Proof::verify(&f, challenge(1), 99).is_ok());
        assert!(Proof::verify(&f, challenge(2), 99).is_err());
        assert!(Proof::verify(&f, challenge(1), 100).is_err());
        f.id = [4; 16];
        assert!(Proof::verify(&f, challenge(1), 99).is_err());
        f.id = [2; 16];
        f.group = Some([4; 16]);
        assert!(Proof::verify(&f, challenge(1), 99).is_err());
        let m = Mutation {
            op: [5; 16],
            revision: Some(1),
            action: Action::Invite(1000),
        };
        let raw = m.signed(&k, f.group, Some([6; 16]), 100);
        assert!(Mutation::verify(&raw, k.public_key(), f.group, Some([6; 16]), 99).is_ok());
        assert!(Mutation::verify(&raw, k.public_key(), f.group, Some([6; 16]), 100).is_err());
        assert!(Message::verify(&raw).is_err());
        let mut envelope = SignedEnvelope::decode(&raw).unwrap();
        envelope.record.push(0);
        assert!(Mutation::verify(
            &envelope.encode(),
            k.public_key(),
            f.group,
            Some([6; 16]),
            99
        )
        .is_err());
        assert!(Frame::decode(&[0xff]).is_err());
        assert!(Frame::decode(&vec![0; FRAME + 1]).is_err());
    }
}

/// `role.list` (no body) and `right.read` (field 1: bot) replies, for servers
/// that echo [`FEATURE_ROLES`].
pub mod roles {
    use super::{bytes, ensure, pack, read_ids, sorted_ids, text, Fields, Invalid, Result, Value};
    use crate::rights::{AnswerRight, Role, MAX_NAMED, MAX_ROLES};
    use crate::Id;
    use Value::*;

    /// Every role of the Group at one revision.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RoleList {
        pub revision: u64,
        pub roles: Vec<Role>,
    }

    impl RoleList {
        pub fn encode(&self) -> Vec<u8> {
            let roles = self.roles.iter().map(encode_role).collect();
            pack(vec![(1, Uint(self.revision)), (2, Array(roles))])
        }

        pub fn decode(fields: Fields) -> Result<Self> {
            let mut f = fields;
            let revision = super::count(&mut f, 1)?;
            let Array(items) = f.required(2).map_err(|_| Invalid)? else {
                return Err(Invalid);
            };
            ensure(items.len() <= MAX_ROLES)?;
            let roles = decode_roles(items, None)?;
            f.finish()?;
            Ok(Self { revision, roles })
        }
    }

    /// One role as `role.list` carries it: members ordered by ID, and their
    /// join revisions in the same order when known.
    pub fn encode_role(r: &Role) -> Value {
        let mut pairs: Vec<(Id, Option<u64>)> = r
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| (*m, r.joined.get(i).copied()))
            .collect();
        pairs.sort_unstable_by_key(|p| p.0);
        let mut fields = vec![
            (1, Bytes(r.id.to_vec())),
            (2, text(&r.name)),
            (3, Array(pairs.iter().map(|p| bytes(&p.0)).collect())),
        ];
        if !r.joined.is_empty() && r.joined.len() == r.members.len() {
            fields.push((
                4,
                Array(pairs.iter().map(|p| Uint(p.1.unwrap_or(0))).collect()),
            ));
        }
        Map(fields)
    }

    /// Roles ordered by ID without repeats, each past `after` when given.
    fn decode_roles(items: Vec<Value>, after: Option<Id>) -> Result<Vec<Role>> {
        let mut roles: Vec<Role> = Vec::with_capacity(items.len());
        for item in items {
            let mut r = Fields::from_value(item).map_err(|_| Invalid)?;
            let id = r.fixed(1)?;
            let name = crate::read_label(&r.text(2)?).map_err(|_| Invalid)?;
            let members = read_ids(&mut r, 3, MAX_NAMED)?;
            // One join revision per member, in the members' order.
            let joined = match r.optional(4) {
                None => Vec::new(),
                Some(Array(revs)) if revs.len() == members.len() => revs
                    .into_iter()
                    .map(|v| match v {
                        Uint(n) if n <= super::MAX => Ok(n),
                        _ => Err(Invalid),
                    })
                    .collect::<Result<Vec<u64>>>()?,
                Some(_) => return Err(Invalid),
            };
            let role = Role {
                id,
                name,
                members,
                joined,
            };
            r.finish()?;
            ensure(
                roles
                    .last()
                    .map(|last| last.id)
                    .or(after)
                    .is_none_or(|before| before < role.id),
            )?;
            roles.push(role);
        }
        Ok(roles)
    }

    /// The most roles one `role.list` page asks for.
    pub const ROLE_PAGE: u64 = 256;

    /// One page of `role.list` from a server that echoed `role-pages`: the
    /// roles past `after` by ID, at most `limit` and as many as fit a
    /// frame. `next`, when set, is the last role's ID: ask again past it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RolePage {
        pub revision: u64,
        pub roles: Vec<Role>,
        pub next: Option<Id>,
    }

    impl RolePage {
        /// The paged request. An empty body asks for the whole list
        /// ([`RoleList`]), as every older client does.
        pub fn request(after: Option<Id>, limit: u64) -> Vec<u8> {
            let mut fields = vec![(2, Uint(limit))];
            fields.extend(after.map(|id| (1, bytes(&id))));
            pack(fields)
        }

        /// `None` for the whole list (an empty body), else the cursor and
        /// limit of a page.
        pub fn parse_request(body: &[u8]) -> Result<Option<(Option<Id>, u64)>> {
            let mut f = Fields::decode(body)?;
            let after = super::optional_id(&mut f, 1)?;
            let limit = match f.optional(2) {
                None if after.is_none() => None,
                Some(Uint(n)) if (1..=ROLE_PAGE).contains(&n) => Some(n),
                _ => return Err(Invalid),
            };
            f.finish()?;
            Ok(limit.map(|limit| (after, limit)))
        }

        pub fn encode(self) -> Vec<u8> {
            let mut fields = vec![
                (1, Uint(self.revision)),
                (2, Array(self.roles.iter().map(encode_role).collect())),
            ];
            fields.extend(self.next.map(|id| (3, bytes(&id))));
            pack(fields)
        }

        /// A page that answers `RolePage::request(after, limit)`.
        pub fn decode(fields: Fields, after: Option<Id>, limit: u64) -> Result<Self> {
            let mut f = fields;
            let revision = super::count(&mut f, 1)?;
            let Array(items) = f.required(2).map_err(|_| Invalid)? else {
                return Err(Invalid);
            };
            ensure(items.len() as u64 <= limit)?;
            let roles = decode_roles(items, after)?;
            let next = super::optional_id(&mut f, 3)?;
            f.finish()?;
            // A page with more after it ends at its cursor, and brings a row.
            if let Some(next) = next {
                ensure(roles.last().map(|r| r.id) == Some(next))?;
            }
            Ok(Self {
                revision,
                roles,
                next,
            })
        }
    }

    /// A bot's `answer` right at one revision. `right` is `None` when none
    /// was ever saved: the server then does not restrict who it answers.
    ///
    /// Only the owner and admins see who holds it. For anyone else `right`
    /// carries no holders and `allowed` says whether the reader may ask.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RightRead {
        pub revision: u64,
        pub right: Option<AnswerRight>,
        /// The Group owner's member ID, who reads every restricted answer.
        pub owner: Id,
        /// Set for readers who may not edit: whether they may ask the bot.
        pub allowed: Option<bool>,
        /// PENDING architecture review (D7): the bot's signed kind. Key 8,
        /// sent only as 1. A personal bot's holders go to its owner alone.
        pub personal: bool,
        /// PENDING REVIEW (D2/D3): a personal bot's current rights version,
        /// key 9, only beside key 8 (0 before its owner set one). An answer
        /// authorization (`wire::answer`) must name exactly this version.
        pub personal_version: Option<u64>,
    }

    impl RightRead {
        pub fn request(bot: Id) -> Vec<u8> {
            pack(vec![(1, Bytes(bot.to_vec()))])
        }

        pub fn target(body: &[u8]) -> Result<Id> {
            let mut f = Fields::decode(body)?;
            let bot = f.fixed(1)?;
            f.finish()?;
            Ok(bot)
        }

        pub fn encode(&self) -> Vec<u8> {
            let mut fields = vec![(1, Uint(self.revision)), (6, Bytes(self.owner.to_vec()))];
            if let Some(r) = &self.right {
                fields.push((2, Uint(1)));
                // Holders only for those who may edit.
                if self.allowed.is_none() {
                    fields.push((3, Uint(u64::from(r.everyone))));
                    fields.push((4, sorted_ids(&r.roles)));
                    fields.push((5, sorted_ids(&r.people)));
                }
            }
            if let Some(allowed) = self.allowed {
                fields.push((7, Uint(u64::from(allowed))));
            }
            if self.personal {
                fields.push((8, Uint(1)));
                if let Some(v) = self.personal_version {
                    fields.push((9, Uint(v)));
                }
            }
            fields.sort_by_key(|(k, _)| *k);
            pack(fields)
        }

        pub fn decode(fields: Fields) -> Result<Self> {
            let mut f = fields;
            let revision = super::count(&mut f, 1)?;
            let set = match f.optional(2) {
                None => false,
                Some(Uint(1)) => true,
                Some(_) => return Err(Invalid),
            };
            // A reader who may not edit gets no holders, and must get `allowed`.
            let projected = f.optional(7);
            let allowed = match projected {
                None => None,
                Some(Uint(n)) if n <= 1 => Some(n == 1),
                Some(_) => return Err(Invalid),
            };
            let right = match (set, allowed) {
                (false, _) => None,
                (true, Some(_)) => Some(AnswerRight::default()),
                (true, None) => Some(AnswerRight {
                    everyone: super::flag(&mut f, 3)?,
                    roles: read_ids(&mut f, 4, MAX_ROLES)?,
                    people: read_ids(&mut f, 5, MAX_NAMED)?,
                }),
            };
            let owner = f.fixed(6)?;
            let personal = match f.optional(8) {
                None => false,
                Some(Uint(1)) => true,
                Some(_) => return Err(Invalid),
            };
            let personal_version = match f.optional(9) {
                None => None,
                Some(Uint(v)) if personal && v <= super::MAX => Some(v),
                Some(_) => return Err(Invalid),
            };
            f.finish()?;
            Ok(Self {
                revision,
                right,
                owner,
                allowed,
                personal,
                personal_version,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn role_pages_read_back_and_end_at_their_cursor() {
            let role = |n: u8| Role {
                id: [n; 16],
                name: format!("Role {n}"),
                members: vec![[1; 16]],
                joined: vec![],
            };
            let page = |roles: Vec<Role>, next: Option<Id>| RolePage {
                revision: 4,
                roles,
                next,
            };
            let read = |p: RolePage, after, limit| {
                RolePage::decode(Fields::decode(&p.encode()).unwrap(), after, limit)
            };
            let full = page(vec![role(2), role(3)], Some([3; 16]));
            assert_eq!(read(full.clone(), Some([1; 16]), 2).unwrap(), full);
            // Short with a cursor: fine when it ends there.
            assert!(read(page(vec![role(2)], Some([2; 16])), None, 5).is_ok());
            assert!(read(page(vec![role(2)], Some([3; 16])), None, 5).is_err());
            assert!(read(page(vec![], Some([3; 16])), None, 5).is_err());
            assert!(read(page(vec![], None), Some([9; 16]), 5).is_ok());
            // Past the cursor, in order, within the limit.
            assert!(read(page(vec![role(2)], None), Some([2; 16]), 5).is_err());
            assert!(read(page(vec![role(3), role(2)], None), None, 5).is_err());
            assert!(read(page(vec![role(2), role(3)], None), None, 1).is_err());
            // Requests: empty for the whole list, else a limit in range.
            assert_eq!(RolePage::parse_request(&pack(vec![])).unwrap(), None);
            assert_eq!(
                RolePage::parse_request(&RolePage::request(Some([2; 16]), 7)).unwrap(),
                Some((Some([2; 16]), 7))
            );
            for bad in [0, ROLE_PAGE + 1] {
                assert!(RolePage::parse_request(&RolePage::request(None, bad)).is_err());
            }
            assert!(RolePage::parse_request(&pack(vec![(1, bytes(&[2; 16]))])).is_err());
        }

        #[test]
        fn a_long_role_name_is_written_only_with_long_names_and_read_by_all() {
            let long = "r".repeat(crate::rights::MAX_ROLE_NAME + 1);
            // Without `long-names-v1` a writer stays within 64 characters:
            // the client before sending, the server for that connection.
            let action = super::super::Action::SaveRole {
                role: [1; 16],
                name: long.clone(),
                members: vec![],
            };
            assert!(action.within_name_limits().is_err());
            let command = crate::Command::SaveRole {
                role: [1; 16],
                name: long.clone(),
                members: vec![],
            };
            assert!(command.within_name_limits().is_err());
            // With it there is no character limit: the name is any label.
            let widest = "\u{1f980}".repeat(crate::MAX_LABEL_BYTES / 4);
            assert_eq!(crate::read_label(&widest), Ok(widest.clone()));
            let list = |name: String| RoleList {
                revision: 1,
                roles: vec![Role {
                    id: [1; 16],
                    name,
                    members: vec![],
                    joined: vec![],
                }],
            };
            let read =
                |name: String| RoleList::decode(Fields::decode(&list(name).encode()).unwrap());
            assert_eq!(read(long.clone()).unwrap(), list(long));
            for bad in [
                String::new(),
                "a\u{0}b".into(),
                "a".repeat(crate::MAX_LABEL_BYTES + 1),
            ] {
                assert!(read(bad).is_err());
            }
        }

        #[test]
        fn replies_read_back_and_unset_differs_from_nobody() {
            let list = RoleList {
                revision: 7,
                roles: vec![Role {
                    id: [1; 16],
                    name: "Finance".into(),
                    members: vec![[2; 16], [3; 16]],
                    joined: vec![4, 6],
                }],
            };
            let back = RoleList::decode(Fields::decode(&list.encode()).unwrap()).unwrap();
            assert_eq!(back, list);
            for right in [
                None,
                Some(AnswerRight::default()),
                Some(AnswerRight {
                    everyone: true,
                    roles: vec![[1; 16]],
                    people: vec![[2; 16]],
                }),
            ] {
                let read = RightRead {
                    revision: 3,
                    right,
                    owner: [9; 16],
                    allowed: None,
                    personal: false,
                    personal_version: None,
                };
                assert_eq!(
                    RightRead::decode(Fields::decode(&read.encode()).unwrap()).unwrap(),
                    read
                );
            }
            // A projection for someone who may not edit carries no holders.
            let full = AnswerRight {
                everyone: false,
                roles: vec![[1; 16]],
                people: vec![[2; 16]],
            };
            let projected = RightRead {
                revision: 3,
                right: Some(full),
                owner: [9; 16],
                allowed: Some(true),
                personal: false,
                personal_version: None,
            };
            let back = RightRead::decode(Fields::decode(&projected.encode()).unwrap()).unwrap();
            assert_eq!(back.right, Some(AnswerRight::default()));
            assert_eq!(back.allowed, Some(true));
            // Unsorted role IDs are refused.
            let unsorted = RoleList {
                revision: 1,
                roles: vec![
                    Role {
                        id: [2; 16],
                        name: "B".into(),
                        members: vec![],
                        joined: vec![],
                    },
                    Role {
                        id: [1; 16],
                        name: "A".into(),
                        members: vec![],
                        joined: vec![],
                    },
                ],
            };
            assert!(RoleList::decode(Fields::decode(&unsorted.encode()).unwrap()).is_err());
        }
    }
}
