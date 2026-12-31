//! Headless native client. Provision trust and scoped signing keys out of band.
//! Each connection is bound to one Group and one fresh authentication proof.
mod account;
pub use account::{Redeemed, RevokeAnswer};
mod body;
pub use body::{is_long, LongDraft};
mod bot;
mod bot_keys;
mod directory;
mod files;
pub use files::{FileBytes, Upload};
mod genesis;
mod log;
mod member_keys;
pub use genesis::{GenesisStatus, OwnerTransfer};
pub use log::LogPage;
pub use owner::OwnerPages;
mod outline;
pub mod owner;
mod pairing;
pub mod private;
mod reactions;
mod renew;
pub use ahead::Ahead;
pub use bot::{Ask, BotClient, Mention, Mentions, ReplyStatus};
pub use kept::{Connections, Kept, SignIn, SigningIn};
pub use outline::Outline;
pub use pairing::{ClaimState, SetupCandidate};
mod ahead;
mod kept;
mod transport;
mod unread;
pub use directory::{
    Bot, ChannelInfo, ChannelSummary, GroupDirectory, Member, Page, PAGE_LIMIT, ROSTER_PAGE,
};
pub use live::{ChannelAck, Event, LiveEvent, SubscribeAck, SubscribeOptions, Subscription};
use mousse_net_core::identity::SoftwareKey;
use renew::Renewal;
pub use renew::{PassFuture, PassProvider};
pub use spaces_core::locator;
pub use spaces_core::wire::mentions::Mentions as Extension;
pub use spaces_core::wire::{DeviceRequest, Meta, PendingState, SpaceSigner};
use spaces_core::{
    wire::{
        self, bytes, count, flag, pack, public, Action, Fields, Login, Message, Mutation, Owner,
        Pending, Value::*,
    },
    Id, PublicKey,
};
use std::{
    fs::File,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
pub use transport::pin;
#[cfg(feature = "test-names")]
pub use transport::resolve_name_for_tests;
use transport::Transport;
mod live;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    #[error("trust_failed")]
    Trust,
    #[error("transport_unavailable")]
    Transport,
    #[error("invalid_record")]
    Invalid,
    #[error("access_denied")]
    Denied,
    #[error("name_unavailable")]
    NameUnavailable,
    #[error("invalid_name")]
    InvalidName,
    #[error("storage_unavailable")]
    StorageUnavailable,
    #[error("busy")]
    Busy,
    #[error("id_conflict")]
    Conflict,
    #[error("stale_revision")]
    Stale,
    #[error("limit")]
    Limit,
    #[error("pairing_failed")]
    Pairing,
    #[error("outbox_unavailable")]
    Outbox,
    #[error("update_required")]
    UpdateRequired,
    #[error("reset_required")]
    ResetRequired,
    /// A private send named an epoch whose readers changed: nothing was stored.
    #[error("readers_changed")]
    ReadersChanged,
    /// A chosen reader has no device enrolled to open a private conversation yet.
    #[error("readers_not_ready")]
    ReadersNotReady,
    /// A trusted host name resolved to no address the link address rules allow.
    #[error("blocked_address")]
    Blocked,
    /// A file request to fix (`files-v1`): bad name, type, size or offset, a
    /// hash mismatch, or a send naming an incomplete upload.
    #[error("invalid_request")]
    Request,
    /// The message expired, was deleted or is not in that channel, or the
    /// upload expired.
    #[error("gone")]
    Gone,
    /// An account-device refusal the server named
    /// (`spaces_core::wire::account::CODES`).
    #[error("{0}")]
    Account(&'static str),
    /// The server does not serve this (no `account-devices` echo).
    #[error("unsupported")]
    Unsupported,
    /// Signing in to a hosted Group again needs a pass the host lacks
    /// ([`SignIn`]).
    #[error("pass_required")]
    PassRequired,
}
impl From<wire::Invalid> for Error {
    fn from(_: wire::Invalid) -> Self {
        Self::Invalid
    }
}
impl From<mousse_net_core::cbor::FieldError> for Error {
    fn from(_: mousse_net_core::cbor::FieldError) -> Self {
        Self::Invalid
    }
}
pub type Result<T> = std::result::Result<T, Error>;
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| Error::Invalid)?;
    Ok(b)
}
/// How long a server that refused hello feature declarations is treated as
/// an older server before the client declares features again (default ten
/// minutes). Applies to the whole process.
pub fn set_feature_probe_interval(interval: std::time::Duration) {
    transport::legacy::set_interval(interval);
}

/// Tests only (feature `test-hooks`): declare `names` in `hello` instead of
/// this client's feature names, for connections made on the calling thread
/// (`None` restores them).
#[cfg(feature = "test-hooks")]
pub fn set_hello_names_on_this_thread(names: Option<&'static [&'static str]>) {
    transport::names::set_test_order(names);
}

/// Tests only (feature `test-hooks`): every feature name this client
/// declares in `hello`, in order.
#[cfg(feature = "test-hooks")]
pub fn hello_names() -> &'static [&'static str] {
    transport::names::ORDER_ALL
}

/// From now on, every connection this process opens declares
/// `long-names-v1`: its host reads names of any length and short directory
/// pages. Call it only for such a host; it cannot be undone. Connections
/// already open keep what they declared.
pub fn declare_long_names() {
    transport::names::declare_long_names();
}

/// From now on, every connection this process opens declares
/// `sealed-unbounded-v1`: its host reads private replies past the old count
/// caps (more than 32 mentions). Call it only for such a host; it cannot be
/// undone. A connection that leaves it out withdraws this device's ability
/// on the server until it declares again.
pub fn declare_sealed_unbounded() {
    transport::names::declare_sealed_unbounded();
}

/// Refuse, before sending, a name past the old limits to a server that did
/// not echo `long-names-v1`: it would refuse it and close the socket.
fn names_fit(transport: &Transport, action: &Action) -> Result<()> {
    if transport.server_long_names {
        return Ok(());
    }
    action.within_name_limits().map_err(|_| Error::InvalidName)
}

pub fn now() -> Result<u64> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?;
    u64::try_from(ts.as_millis()).map_err(|_| Error::Invalid)
}

/// Review an untrusted app URI or paste locally, without DNS, keys or a session.
/// Use the returned action and destination for explicit confirmation.
pub fn preview_locator(
    input: &str,
    context: locator::Context,
) -> locator::Result<locator::Preview> {
    let time = now().map_err(|_| locator::Error::Invalid)?;
    locator::Locator::parse(input, time, context)?.preview(time, context)
}

/// Where the server listens. A name is resolved at connect time and is also
/// the TLS server name and the WebSocket `Host`.
#[derive(Clone, Debug, PartialEq)]
pub enum Address {
    Socket(SocketAddr),
    Name { host: String, port: u16 },
}
impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Self::Socket(addr)
    }
}
impl Address {
    /// The socket address when this is a loopback IP with a fixed port.
    pub fn loopback(&self) -> Option<SocketAddr> {
        match self {
            Self::Socket(a) if a.ip().is_loopback() && a.port() != 0 => Some(*a),
            _ => None,
        }
    }
}
impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(a) => a.fmt(f),
            Self::Name { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// How the TLS certificate is trusted. The server signing key in
/// [`Endpoint::server`] is always checked in `hello` as well.
#[derive(Clone, Debug, PartialEq)]
pub enum Trust {
    /// A provisioned CA certificate and a mandatory leaf SPKI pin. With an
    /// empty `ca`, the pinned leaf alone, with no CA chain or name: an
    /// spki-mode link's trust, for a server a person confirmed adding.
    Pinned { ca: Vec<u8>, spki: [u8; 32] },
    /// A CA-validated certificate for a host name, with an optional SPKI pin.
    /// `roots: None` uses the public WebPKI roots; `Some` replaces them with
    /// the given DER root certificates (a private PKI or tests).
    WebPki {
        spki: Option<[u8; 32]>,
        roots: Option<Vec<Vec<u8>>>,
    },
}

/// The server's answer to [`Endpoint::find_pending`].
pub enum Found {
    Request(Pending, PendingState),
    /// No request for this key and invitation.
    None,
    /// Not final: the key is a member whose approval predates invitation tracking.
    Unknown,
}

/// Which addresses a host name may be reached at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Whatever it resolves to: hosted, configured and test servers.
    Any,
    /// A server a person trusted by host name from a link: at every
    /// connection, only the resolved addresses the link address rules allow
    /// (spec/locators.md), and a private one only if it was reviewed as
    /// private. None allowed is `Error::Blocked`. An address literal is the
    /// address itself and is not checked again.
    Checked { private: bool },
}

#[derive(Clone)]
pub struct Endpoint {
    pub address: Address,
    pub trust: Trust,
    pub server: PublicKey,
    /// Declare optional protocol features in `hello`. Only compatibility
    /// tests turn this off to act as an older client.
    pub declare_features: bool,
    pub reach: Reach,
}
impl Endpoint {
    /// Reach the server at `address` with `trust` and take its signing key
    /// from its signed hello, only if the key's SHA-256 is `fingerprint`.
    /// For adding a server a person confirmed from a link: `Error::Trust`
    /// when the TLS pin or the key differs, `Error::Transport` when the
    /// server cannot be reached. With `dial`, only those addresses are
    /// dialed, the ones the caller checked for a host name, which stays the
    /// TLS name; the name is not resolved again.
    pub async fn discover(
        address: Address,
        trust: Trust,
        fingerprint: [u8; 32],
        dial: Option<&[SocketAddr]>,
    ) -> Result<Self> {
        use sha2::{Digest, Sha256};
        // Not used before the key is known: only the hello is sent.
        let unknown = SoftwareKey::from_secret_bytes(&[1; 32])
            .map_err(|_| Error::Invalid)?
            .public_key();
        let probe = Self {
            address,
            trust,
            server: unknown,
            declare_features: false,
            reach: Reach::Any,
        };
        let client = random()?;
        let (_, mut response) = Box::pin(Transport::hello_via(&probe, client, None, dial)).await?;
        let raw = response.bytes(1)?;
        let server = wire::Challenge::named_server(&raw).map_err(|_| Error::Trust)?;
        let named: [u8; 32] = Sha256::digest(server.as_bytes()).into();
        if named != fingerprint {
            return Err(Error::Trust);
        }
        wire::Challenge::verify(&raw, server, client, now()?).map_err(|_| Error::Trust)?;
        Ok(Self {
            server,
            declare_features: true,
            ..probe
        })
    }

    /// A pinned endpoint: provisioned CA, SPKI pin and server signing key.
    pub fn pinned(
        address: impl Into<Address>,
        ca: Vec<u8>,
        spki: [u8; 32],
        server: PublicKey,
    ) -> Self {
        Self {
            address: address.into(),
            trust: Trust::Pinned { ca, spki },
            server,
            declare_features: true,
            reach: Reach::Any,
        }
    }
}
/// One of the caller's own devices.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub id: Id,
    pub revoked: bool,
    pub current: bool,
    pub added_at: Option<u64>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Devices {
    pub devices: Vec<Device>,
    pub requests: Vec<DeviceRequest>,
    /// Pass as `after` to list the next page of the same kind.
    pub next: Option<Id>,
    /// From a server that pages requests: pass to [`Client::devices_with`]
    /// for the next page of them.
    pub requests_next: Option<Id>,
}
pub struct Created {
    pub group: Id,
    pub owner: Id,
    pub general: Id,
}
#[derive(Debug, PartialEq)]
pub struct GroupInfo {
    pub name: String,
    pub revision: u64,
    /// Zero means the standalone server has no automatic cutoff.
    pub retention_days: u64,
    pub members_can_add_channels: bool,
    pub members_can_invite: bool,
}
pub struct Client<'a, K: SpaceSigner + ?Sized = SoftwareKey> {
    transport: kept::Lent,
    /// Signs in again when a kept connection turns out to be lost.
    again: Option<&'a dyn SignIn<K>>,
    /// It goes on with a kept connection, not with one of its own.
    reused: bool,
    device: &'a K,
    group: Id,
    member: Id,
    device_id: Id,
    /// The Group's version last heard.
    revision: u64,
    /// Whether it was heard by this client. A kept connection starts with the
    /// one heard long before, and its first answer may bring a newer one, as a
    /// sign-in would. From then on every page must be of that version.
    current: bool,
    server: PublicKey,
    /// Set for a managed session that renews its pass itself.
    renewal: Option<Renewal>,
    /// Pass expiry and renewal-due time (Unix ms) for managed sessions, passed
    /// to `Subscription` so live sockets can `reauth` in place.
    pass_schedule: Option<(u64, u64)>,
}
impl Endpoint {
    pub async fn create(&self, creator: &SoftwareKey, op: Id, owner: Owner) -> Result<Created> {
        let (mut transport, mut auth) =
            Transport::authenticate(self, creator, None, Login::Creator).await?;
        if auth.text(7)? != "creator" {
            return Err(Error::Invalid);
        }
        let command = Mutation {
            op,
            revision: None,
            action: Action::Create(owner),
        };
        names_fit(&transport, &command.action)?;
        let signed = command.signed(creator, None, None, now()? + 60_000);
        let mut f = transport
            .exchange("command", pack(vec![(1, Bytes(signed))]), "ok")
            .await?;
        if f.uint(4)? != 1 {
            return Err(Error::Invalid);
        }
        Ok(Created {
            group: f.fixed(1)?,
            owner: f.fixed(2)?,
            general: f.fixed(3)?,
        })
    }
    /// Look up a create sent with this creator key, operation ID and owner
    /// record without running it. `None` means the server has no such Group.
    pub async fn create_status(
        &self,
        creator: &SoftwareKey,
        op: Id,
        owner: Owner,
    ) -> Result<Option<Created>> {
        let (mut transport, mut auth) =
            Transport::authenticate(self, creator, None, Login::Creator).await?;
        if auth.text(7)? != "creator" {
            return Err(Error::Invalid);
        }
        let command = Mutation {
            op,
            revision: None,
            action: Action::Create(owner),
        };
        names_fit(&transport, &command.action)?;
        let signed = command.signed(creator, None, None, now()? + 60_000);
        let mut f = transport
            .exchange("status", pack(vec![(1, Bytes(signed))]), "ok")
            .await?;
        let group: Id = match f.optional(1) {
            None => {
                f.finish()?;
                return Ok(None);
            }
            Some(Bytes(raw)) => raw.try_into().map_err(|_| Error::Invalid)?,
            Some(_) => return Err(Error::Invalid),
        };
        let created = Created {
            group,
            owner: f.fixed(2)?,
            general: f.fixed(3)?,
        };
        if f.uint(4)? != 1 {
            return Err(Error::Invalid);
        }
        Ok(Some(created))
    }

    pub async fn join(
        &self,
        device: &SoftwareKey,
        group: Id,
        invite: Id,
        display: &str,
    ) -> Result<Pending> {
        self.join_noting(device, group, invite, display, || Ok(()))
            .await
    }

    /// Like `join`, but calls `noted` once the server's challenge has arrived
    /// and before the signed application is sent. An error stops the send.
    /// The application can only land within that challenge's lifetime.
    pub async fn join_noting(
        &self,
        device: &SoftwareKey,
        group: Id,
        invite: Id,
        display: &str,
        noted: impl FnOnce() -> Result<()>,
    ) -> Result<Pending> {
        let login = Login::Join {
            invite,
            display: display.into(),
        };
        let (_, mut f) =
            Transport::authenticate_with(self, Some(group), login, |login, challenge, request| {
                noted()?;
                Ok(login.body(challenge, Some(group), request, device))
            })
            .await?;
        Ok(Pending {
            id: f.fixed(1)?,
            applicant: device.public_key(),
            display: display.into(),
            expires: count(&mut f, 2)?,
        })
    }

    /// Ask to join a hosted Space with a `join` pass bound to `invite`.
    pub async fn join_managed(
        &self,
        device: &SoftwareKey,
        group: Id,
        invite: Id,
        display: &str,
        pass: Vec<u8>,
    ) -> Result<Pending> {
        let login = Login::ManagedJoin {
            pass,
            invite,
            display: display.into(),
        };
        let (_, mut f) = Transport::authenticate(self, device, Some(group), login).await?;
        Ok(Pending {
            id: f.fixed(1)?,
            applicant: device.public_key(),
            display: display.into(),
            expires: count(&mut f, 2)?,
        })
    }

    /// Ask to add this new key to an existing member. Another active device
    /// of that member approves it with `Action::ApproveDevice`; then `open`.
    pub async fn add_device(
        &self,
        device: &SoftwareKey,
        group: Id,
        member: Id,
    ) -> Result<DeviceRequest> {
        let login = Login::AddDevice { member };
        let (_, mut f) = Transport::authenticate(self, device, Some(group), login).await?;
        let request = DeviceRequest {
            id: f.fixed(1)?,
            applicant: device.public_key(),
            expires: count(&mut f, 2)?,
        };
        f.finish()?;
        Ok(request)
    }

    pub async fn pending_status(
        &self,
        device: &SoftwareKey,
        group: Id,
        id: Id,
    ) -> Result<PendingState> {
        self.applicant_request(device, group, id, Login::PendingStatus(id))
            .await
    }

    /// Check a hosted join request with the `join` pass for its invite.
    pub async fn pending_status_managed(
        &self,
        device: &SoftwareKey,
        group: Id,
        id: Id,
        pass: Vec<u8>,
    ) -> Result<PendingState> {
        self.pending_status_managed_with_signer(device, group, id, pass)
            .await
    }

    /// Check a hosted join request with a [`SpaceSigner`] and the `join` pass for its invite.
    pub async fn pending_status_managed_with_signer<K: SpaceSigner + ?Sized>(
        &self,
        device: &K,
        group: Id,
        id: Id,
        pass: Vec<u8>,
    ) -> Result<PendingState> {
        let login = Login::ManagedPending {
            pass,
            id,
            cancel: false,
        };
        self.applicant_request_with_signer(device, group, id, login)
            .await
    }

    /// Cancel a hosted join request with the `join` pass for its invite.
    pub async fn cancel_pending_managed(
        &self,
        device: &SoftwareKey,
        group: Id,
        id: Id,
        pass: Vec<u8>,
    ) -> Result<PendingState> {
        self.cancel_pending_managed_with_signer(device, group, id, pass)
            .await
    }

    /// Cancel a hosted join request with a [`SpaceSigner`] and the `join` pass for its invite.
    pub async fn cancel_pending_managed_with_signer<K: SpaceSigner + ?Sized>(
        &self,
        device: &K,
        group: Id,
        id: Id,
        pass: Vec<u8>,
    ) -> Result<PendingState> {
        let login = Login::ManagedPending {
            pass,
            id,
            cancel: true,
        };
        self.applicant_request_with_signer(device, group, id, login)
            .await
    }

    /// An approval that committed first is reported as Approved, never undone.
    pub async fn cancel_pending(
        &self,
        device: &SoftwareKey,
        group: Id,
        id: Id,
    ) -> Result<PendingState> {
        self.applicant_request(device, group, id, Login::PendingCancel(id))
            .await
    }

    /// Find this key's own request for an invitation after a lost join reply.
    /// [`Found::None`] is the server's explicit answer that it holds none.
    /// Read-only. `None` is the server's explicit answer that it holds no
    /// request for this key and invitation; any error leaves that unknown.
    pub async fn find_pending(&self, device: &SoftwareKey, group: Id, invite: Id) -> Result<Found> {
        let (_, mut f) =
            Transport::authenticate(self, device, Some(group), Login::PendingFind(invite)).await?;
        let state = match f.text(2)?.as_str() {
            "none" => {
                f.finish()?;
                return Ok(Found::None);
            }
            "unknown" => {
                f.finish()?;
                return Ok(Found::Unknown);
            }
            "pending" => PendingState::Pending,
            "closed" => PendingState::Closed,
            "approved" => PendingState::Approved,
            _ => return Err(Error::Invalid),
        };
        let id = f.fixed(1)?;
        // Only a pending request carries its expiry.
        let expires = match state {
            PendingState::Pending => count(&mut f, 3)?,
            _ => 0,
        };
        f.finish()?;
        let pending = Pending {
            id,
            applicant: device.public_key(),
            display: String::new(),
            expires,
        };
        Ok(Found::Request(pending, state))
    }

    async fn applicant_request(
        &self,
        device: &SoftwareKey,
        group: Id,
        id: Id,
        login: Login,
    ) -> Result<PendingState> {
        self.applicant_request_with_signer(device, group, id, login)
            .await
    }

    async fn applicant_request_with_signer<K: SpaceSigner + ?Sized>(
        &self,
        device: &K,
        group: Id,
        id: Id,
        login: Login,
    ) -> Result<PendingState> {
        let status = matches!(
            login,
            Login::PendingStatus(_) | Login::ManagedPending { cancel: false, .. }
        );
        let (_, mut f) =
            Transport::authenticate_with(self, Some(group), login, |login, challenge, request| {
                Ok(login.body_with_signer(challenge, Some(group), request, device)?)
            })
            .await?;
        if f.fixed::<16>(1)? != id {
            return Err(Error::Invalid);
        }
        let state = match f.text(2)?.as_str() {
            "pending" if status => PendingState::Pending,
            "closed" => PendingState::Closed,
            "approved" => PendingState::Approved,
            _ => return Err(Error::Invalid),
        };
        f.finish()?;
        Ok(state)
    }

    /// Bind the owner in a staged hosted Space with an `initialize` pass.
    pub async fn initialize(
        &self,
        device: &SoftwareKey,
        group: Id,
        pass: Vec<u8>,
        op: Id,
        name: &str,
        display: &str,
    ) -> Result<Created> {
        let login = Login::Initialize {
            pass,
            op,
            name: name.into(),
            display: display.into(),
        };
        let (_, mut f) = Transport::authenticate(self, device, Some(group), login).await?;
        if f.fixed::<16>(1)? != group || f.uint(4)? != 1 {
            return Err(Error::Invalid);
        }
        Ok(Created {
            group,
            owner: f.fixed(2)?,
            general: f.fixed(3)?,
        })
    }

    /// Open a hosted Space and keep it open: the first pass and each renewal
    /// come from `provider`, asked when about 30% of a pass's lifetime remains.
    pub async fn open_managed_renewing<'a>(
        &self,
        device: &'a SoftwareKey,
        group: Id,
        mut provider: impl PassProvider + 'static,
    ) -> Result<Client<'a>> {
        let pass = provider.pass().await?;
        let renewal = Renewal::new(Box::new(provider), &pass)?;
        let mut client = self.open_managed(device, group, pass).await?;
        client.renewal = Some(renewal);
        Ok(client)
    }

    /// Open a hosted Space with an `open` pass. Renew the pass before it
    /// expires with [`Client::reauth`], or use [`Self::open_managed_renewing`].
    pub async fn open_managed<'a>(
        &self,
        device: &'a SoftwareKey,
        group: Id,
        pass: Vec<u8>,
    ) -> Result<Client<'a>> {
        let pass_schedule = renew::schedule(&pass).ok();
        let (transport, mut f) =
            Transport::authenticate(self, device, Some(group), Login::ManagedOpen { pass }).await?;
        if f.text(7)? != "managed" || count(&mut f, 5)? != 1 {
            return Err(Error::Invalid);
        }
        let member = f.fixed(1)?;
        Client::new(self, transport, device, group, member, f, pass_schedule)
    }

    /// Open a hosted Space with an `open` pass signed directly by a
    /// [`SpaceSigner`] (no raw `SoftwareKey` required).
    pub async fn open_managed_signer<'a, K: SpaceSigner + ?Sized>(
        &self,
        device: &'a K,
        group: Id,
        pass: Vec<u8>,
    ) -> Result<Client<'a, K>> {
        let pass_schedule = renew::schedule(&pass).ok();
        let (transport, mut f) = Transport::authenticate_with(
            self,
            Some(group),
            Login::ManagedOpen { pass },
            |login, challenge, request| {
                Ok(login.body_with_signer(challenge, Some(group), request, device)?)
            },
        )
        .await?;
        if f.text(7)? != "managed" || count(&mut f, 5)? != 1 {
            return Err(Error::Invalid);
        }
        let member = f.fixed(1)?;
        Client::new(self, transport, device, group, member, f, pass_schedule)
    }

    /// Bind the owner in a staged hosted Space with a [`SpaceSigner`].
    pub async fn initialize_with_signer<K: SpaceSigner + ?Sized>(
        &self,
        device: &K,
        group: Id,
        pass: Vec<u8>,
        op: Id,
        name: &str,
        display: &str,
    ) -> Result<Created> {
        let login = Login::Initialize {
            pass,
            op,
            name: name.into(),
            display: display.into(),
        };
        let (_, mut f) =
            Transport::authenticate_with(self, Some(group), login, |login, challenge, request| {
                Ok(login.body_with_signer(challenge, Some(group), request, device)?)
            })
            .await?;
        if f.fixed::<16>(1)? != group || f.uint(4)? != 1 {
            return Err(Error::Invalid);
        }
        Ok(Created {
            group,
            owner: f.fixed(2)?,
            general: f.fixed(3)?,
        })
    }

    /// Request to join a hosted Space through an invite using a [`SpaceSigner`].
    pub async fn join_managed_with_signer<K: SpaceSigner + ?Sized>(
        &self,
        device: &K,
        group: Id,
        invite: Id,
        display: &str,
        pass: Vec<u8>,
    ) -> Result<Pending> {
        let login = Login::ManagedJoin {
            pass,
            invite,
            display: display.into(),
        };
        let (_, mut f) =
            Transport::authenticate_with(self, Some(group), login, |login, challenge, request| {
                Ok(login.body_with_signer(challenge, Some(group), request, device)?)
            })
            .await?;
        let pending = Pending {
            id: f.fixed(1)?,
            applicant: device.public_key(),
            display: display.into(),
            expires: count(&mut f, 2)?,
        };
        f.finish()?;
        Ok(pending)
    }

    /// Open a hosted Space with an `open` pass. `auth` proves the login and
    /// must be the key the pass names; `device` signs later records and
    /// must report the same public key.
    pub async fn open_managed_with_signer<'a, K: SpaceSigner + ?Sized>(
        &self,
        auth: &SoftwareKey,
        device: &'a K,
        group: Id,
        pass: Vec<u8>,
    ) -> Result<Client<'a, K>> {
        if auth.public_key() != device.public_key() {
            return Err(Error::Invalid);
        }
        let pass_schedule = renew::schedule(&pass).ok();
        let (transport, mut f) =
            Transport::authenticate(self, auth, Some(group), Login::ManagedOpen { pass }).await?;
        if f.text(7)? != "managed" || count(&mut f, 5)? != 1 {
            return Err(Error::Invalid);
        }
        let member = f.fixed(1)?;
        Client::new(self, transport, device, group, member, f, pass_schedule)
    }

    pub async fn open<'a>(&self, device: &'a SoftwareKey, group: Id) -> Result<Client<'a>> {
        self.open_with_signer(device, group).await
    }

    /// Use a stable enrolled key for Group reads and text messages.
    pub async fn open_with_signer<'a, K: SpaceSigner + ?Sized>(
        &self,
        device: &'a K,
        group: Id,
    ) -> Result<Client<'a, K>> {
        let (transport, mut f) = Transport::authenticate_with(
            self,
            Some(group),
            Login::Open,
            |_, challenge, request| Ok(Login::open_body(challenge, group, request, device)?),
        )
        .await?;
        let member = f.fixed(1)?;
        Client::opened(self, transport, device, group, member, f)
    }
}

impl<'a, K: SpaceSigner + ?Sized> Client<'a, K> {
    /// A standalone session from a login's `open` answer, whose member is
    /// already read.
    pub(crate) fn opened(
        endpoint: &Endpoint,
        transport: Transport,
        device: &'a K,
        group: Id,
        member: Id,
        mut f: Fields,
    ) -> Result<Self> {
        if f.text(7)? != "standalone" || count(&mut f, 5)? != 1 {
            return Err(Error::Invalid);
        }
        Self::new(endpoint, transport, device, group, member, f, None)
    }

    fn new(
        endpoint: &Endpoint,
        transport: Transport,
        device: &'a K,
        group: Id,
        member: Id,
        mut f: Fields,
        pass_schedule: Option<(u64, u64)>,
    ) -> Result<Self> {
        Ok(Client {
            transport: transport.into(),
            again: None,
            reused: false,
            device,
            group,
            server: endpoint.server,
            member,
            device_id: f.fixed(3)?,
            revision: count(&mut f, 6)?,
            current: true,
            renewal: None,
            pass_schedule,
        })
    }
}

pub struct Draft {
    server: PublicKey,
    message: Message,
    signed: Vec<u8>,
    /// Signed mentions or bot annotation, sent with the message.
    meta: Option<(Meta, Vec<u8>)>,
    /// The mentions beyond the annotation's (Stage W), signed once. A retry
    /// resends these exact bytes, so the message identity stays the same.
    extension: Option<(Extension, Vec<u8>)>,
}
impl Draft {
    /// Sign the annotation and, past the old 32 mentions, the extension of
    /// a signed message.
    fn sign(
        server: PublicKey,
        message: Message,
        signed: Vec<u8>,
        mentions: Vec<Id>,
        bot: Option<Id>,
        key: &(impl SpaceSigner + ?Sized),
    ) -> Result<Self> {
        let (head, rest) = wire::mentions::split(mentions);
        let meta = if head.is_empty() && bot.is_none() {
            None
        } else {
            let meta = Meta::for_message(&signed, head, bot)?;
            let raw = meta.signed_with(key)?;
            Some((meta, raw))
        };
        let extension = match (&meta, rest.is_empty()) {
            (_, true) => None,
            (Some((_, annotation)), false) => {
                let ext = Extension::for_message(&signed, annotation, rest)?;
                let raw = ext.signed_with(key)?;
                Some((ext, raw))
            }
            (None, false) => return Err(Error::Invalid),
        };
        Ok(Self {
            server,
            message,
            signed,
            meta,
            extension,
        })
    }
    pub fn id(&self) -> Id {
        self.message.id
    }
    /// Every bot this message mentions, from both records, sorted.
    pub fn mentions(&self) -> Vec<Id> {
        match &self.meta {
            Some((meta, _)) => {
                wire::mentions::merged(meta, self.extension.as_ref().map(|(x, _)| x))
            }
            None => Vec::new(),
        }
    }
    fn annotation(&self) -> Option<&[u8]> {
        self.meta.as_ref().map(|(_, raw)| raw.as_slice())
    }
    fn extension(&self) -> Option<&[u8]> {
        self.extension.as_ref().map(|(_, raw)| raw.as_slice())
    }
    /// Whether this draft needs a server that echoed `unbounded-v1`.
    pub fn needs_unbounded(&self) -> bool {
        self.extension.is_some()
    }
    /// Store this private record transactionally before the first transmission.
    pub fn record(&self) -> Vec<u8> {
        encode_record(
            self.server,
            &self.signed,
            self.annotation(),
            self.extension(),
        )
    }
    /// Use one new file per message in a private, profile-specific outbox.
    pub fn save(&self, path: &Path) -> Result<()> {
        save_record(
            path,
            self.server,
            &self.signed,
            self.annotation(),
            self.extension(),
        )
    }
    pub fn load(path: &Path) -> Result<Self> {
        let (server, signed, meta, extension) = load_record(path, RECORD)?;
        Self::open(server, signed, meta, extension)
    }
    fn open(
        server: PublicKey,
        signed: Vec<u8>,
        meta: Option<Vec<u8>>,
        extension: Option<Vec<u8>>,
    ) -> Result<Self> {
        let (message, digest) = Message::verify(&signed)?;
        // A draft is outbound: its annotation goes to the server as saved,
        // so it keeps the bounds every server admits, unlike a reader's.
        let meta = match meta {
            Some(raw) => Some((wire::legacy::meta(&raw, &message, digest)?, raw)),
            None => None,
        };
        let extension = match (extension, &meta) {
            (None, _) => None,
            (Some(raw), Some((a, annotation))) => Some((
                Extension::verify(&raw, &message, digest, annotation, a)?,
                raw,
            )),
            (Some(_), None) => return Err(Error::Invalid),
        };
        Ok(Self {
            server,
            message,
            signed,
            meta,
            extension,
        })
    }
    fn send_body(&self) -> Vec<u8> {
        self.send_body_at(None)
    }
    /// The `send` body, with the revision it commits at as field 8.
    fn send_body_at(&self, expected: Option<u64>) -> Vec<u8> {
        let mut body = vec![(1, bytes(&self.signed))];
        if let Some(raw) = self.annotation() {
            body.push((2, bytes(raw)));
        }
        if let Some(raw) = self.extension() {
            body.push((5, bytes(raw)));
        }
        if let Some(rev) = expected {
            body.push((8, Uint(rev)));
        }
        pack(body)
    }
}

/// Refuse locally a send naming the revision it commits at (field 8) on a
/// connection whose server did not echo `guarded-send-v1`: it would not be
/// enforced there. `Unsupported`, and nothing is sent.
pub(crate) fn check_guarded(transport: &Transport, expected: Option<u64>) -> Result<()> {
    match expected {
        Some(_) if !transport.server_guarded => Err(Error::Unsupported),
        Some(rev) if rev > wire::MAX => Err(Error::Invalid),
        _ => Ok(()),
    }
}

/// Refuse locally a draft with the mentions extension on a connection whose
/// server did not echo `unbounded-v1`: an older server would close the
/// socket on it. The draft stays in the outbox; its Group's server must update.
pub(crate) fn check_unbounded(transport: &Transport, draft: &Draft) -> Result<()> {
    if draft.needs_unbounded() && !transport.server_unbounded {
        return Err(Error::UpdateRequired);
    }
    Ok(())
}

/// Refuse locally a `send` whose whole encoded frame would pass the
/// session's `send` bound ([`wire::send_bound`]: [`wire::SEND`], or
/// [`wire::FRAME`] for a send with files on a `files-v1` connection): a server
/// closes the socket on it before reading it. A format bound, so `limit`, and
/// nothing is sent.
pub(crate) fn check_send_frame(group: Id, body: &[u8], files: bool) -> Result<()> {
    if !wire::send_fits(group, body, wire::send_bound(files)) {
        return Err(Error::Limit);
    }
    Ok(())
}

/// The largest outbox record: one message, its annotation, its mentions
/// extension and the server key. The extension is bounded by the `send`
/// frame a server takes, so a transport frame bounds the record.
const RECORD: usize = wire::FRAME;
/// The most read of a saved command, which names everyone a channel is for.
const COMMAND_RECORD: usize = 64 << 20;

fn encode_record(
    server: PublicKey,
    signed: &[u8],
    meta: Option<&[u8]>,
    extension: Option<&[u8]>,
) -> Vec<u8> {
    let mut fields = vec![(1, wire::key(server)), (2, bytes(signed))];
    if let Some(raw) = meta {
        fields.push((3, bytes(raw)));
    }
    if let Some(raw) = extension {
        fields.push((4, bytes(raw)));
    }
    pack(fields)
}

fn save_record(
    path: &Path,
    server: PublicKey,
    signed: &[u8],
    meta: Option<&[u8]>,
    extension: Option<&[u8]>,
) -> Result<()> {
    let mut options = File::options();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| Error::Outbox)?;
    file.write_all(&encode_record(server, signed, meta, extension))
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Outbox)?;
    #[cfg(unix)]
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )
    .and_then(|dir| dir.sync_all())
    .map_err(|_| Error::Outbox)?;
    Ok(())
}
/// A record's server key, signed message, annotation and mentions extension.
type Record = (PublicKey, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

fn load_record(path: &Path, limit: usize) -> Result<Record> {
    let mut data = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit as u64).read_to_end(&mut data))
        .map_err(|_| Error::Outbox)?;
    decode_record(&data, limit)
}

fn decode_record(data: &[u8], limit: usize) -> Result<Record> {
    if data.len() >= limit {
        return Err(Error::Invalid);
    }
    let mut f = Fields::decode(data)?;
    let server = public(&mut f, 1)?;
    let signed = f.bytes(2)?;
    let meta = match f.optional(3) {
        None => None,
        Some(Bytes(raw)) => Some(raw),
        Some(_) => return Err(Error::Invalid),
    };
    let extension = match f.optional(4) {
        None => None,
        Some(Bytes(raw)) => Some(raw),
        Some(_) => return Err(Error::Invalid),
    };
    f.finish()?;
    Ok((server, signed, meta, extension))
}

/// A signed member command, including its original revision and expiry.
pub struct PreparedCommand {
    server: PublicKey,
    signed: Vec<u8>,
}

impl PreparedCommand {
    /// The exact signed record, for a caller-owned durable journal.
    pub fn record(&self) -> Vec<u8> {
        encode_record(self.server, &self.signed, None, None)
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        save_record(path, self.server, &self.signed, None, None)
    }
}

pub struct CommandInFlight<'s> {
    transport: &'s mut Transport,
    revision: &'s mut u64,
    request: Id,
    command: Mutation,
}

impl CommandInFlight<'_> {
    /// The reply to a `bot.limits.set`: the owner's limits version after
    /// it, the expected one when nothing changed or one more.
    pub async fn limits_version(self) -> Result<u64> {
        let Action::SetBotLimits { expected, .. } = self.command.action else {
            return Err(Error::Invalid);
        };
        let mut f = self.transport.read(self.request, "ok").await?;
        let version = count(&mut f, 1)?;
        f.finish()?;
        if version != expected && expected.checked_add(1) != Some(version) {
            return Err(Error::Invalid);
        }
        Ok(version)
    }

    pub async fn acknowledge(self) -> Result<Option<Id>> {
        // A bot limits set is personal: it answers the owner's limits version.
        if matches!(self.command.action, Action::SetBotLimits { .. }) {
            self.limits_version().await?;
            return Ok(None);
        }
        let mut f = self.transport.read(self.request, "ok").await?;
        // A mute is personal and leaves the Group revision unchanged.
        if let Action::Mute { channel, muted } = self.command.action {
            if flag(&mut f, 1)? != muted {
                return Err(Error::Invalid);
            }
            f.finish()?;
            return Ok(Some(channel));
        }
        let (revision, id) = match self.command.action {
            Action::Invite(expires) => {
                if count(&mut f, 2)? != expires {
                    return Err(Error::Invalid);
                }
                (count(&mut f, 3)?, Some(f.fixed(1)?))
            }
            Action::Private(_)
            | Action::CreateChannel(_)
            | Action::ApproveDevice { .. }
            | Action::RegisterBot { .. }
            | Action::RegisterPersonalBot { .. } => (count(&mut f, 1)?, Some(f.fixed(2)?)),
            Action::UpdateChannel(channel, _) => {
                if f.fixed::<16>(2)? != channel {
                    return Err(Error::Invalid);
                }
                (count(&mut f, 1)?, Some(channel))
            }
            _ => (count(&mut f, 1)?, None),
        };
        f.finish()?;
        if self.command.revision.and_then(|r| r.checked_add(1)) != Some(revision) {
            return Err(Error::Invalid);
        }
        *self.revision = (*self.revision).max(revision);
        Ok(id)
    }
}
#[derive(Debug, PartialEq)]
pub struct Ack {
    pub id: Id,
    pub seq: u64,
    pub committed: u64,
}
pub struct Row {
    pub message: Message,
    /// Mentions, and the bot ID when a bot wrote this message.
    pub meta: Option<Meta>,
    /// Mentions beyond the annotation's (Stage W), from a server that echoed
    /// `unbounded-v1`.
    pub extension: Option<Extension>,
    /// The verified file record (`files-v1`), if the message has files.
    pub files: Option<wire::files::MessageFiles>,
    /// The verified body record (`parts-v1`) of a long message: the text is
    /// its lead-in, and [`Client::long_text`] reads the whole body.
    pub body: Option<Box<wire::body::Body>>,
    pub seq: u64,
    pub committed: u64,
}
impl Row {
    /// Every bot this message mentions, from both records, sorted.
    pub fn mentions(&self) -> Vec<Id> {
        self.meta.as_ref().map_or_else(Vec::new, |m| {
            wire::mentions::merged(m, self.extension.as_ref())
        })
    }
}
pub struct History {
    pub rows: Vec<Row>,
    pub head: u64,
    /// Sequences up to this one were purged by retention.
    pub floor: u64,
}
impl History {
    /// The `before` cursor of the next older page, or `None` once this page
    /// reaches the channel's first message or its retention floor. Paging
    /// with it reads a channel to its floor, however long it is.
    pub fn older(&self) -> Option<u64> {
        let oldest = self.rows.iter().map(|r| r.seq).min()?;
        (oldest > self.floor.saturating_add(1)).then_some(oldest)
    }
}
pub struct InFlight<'s> {
    transport: &'s mut Transport,
    request: Id,
    id: Id,
}
impl InFlight<'_> {
    pub async fn acknowledge(self) -> Result<Ack> {
        let mut f = self.transport.read(self.request, "ok").await?;
        let seq = count(&mut f, 2)?;
        if f.fixed::<16>(1)? != self.id || seq == 0 || count(&mut f, 3)? != seq {
            return Err(Error::Invalid);
        }
        Ok(Ack {
            id: self.id,
            seq,
            committed: count(&mut f, 4)?,
        })
    }
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    pub fn member(&self) -> Id {
        self.member
    }
    pub fn group(&self) -> Id {
        self.group
    }
    pub fn device_id(&self) -> Id {
        self.device_id
    }
    /// The Group's version now, or as it was when this client first heard it.
    pub async fn revision(&mut self) -> Result<u64> {
        if !self.current {
            self.group_info().await?;
        }
        Ok(self.revision)
    }

    /// Take the version an answer is of. The first one a client hears sets it.
    fn check_revision(&mut self, revision: u64) -> Result<()> {
        if revision < self.revision || (self.current && revision != self.revision) {
            self.transport.drop_ahead();
            return Err(Error::Stale);
        }
        (self.revision, self.current) = (revision, true);
        Ok(())
    }

    /// Take the version of an answer that is whole by itself.
    fn advance_revision(&mut self, revision: u64) -> Result<()> {
        if revision < self.revision {
            return Err(Error::Invalid);
        }
        (self.revision, self.current) = (revision, true);
        Ok(())
    }
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Convenience for a new command. To recover a lost reply use prepare_command
    /// once and keep the returned record until acknowledgement.
    pub async fn command(&mut self, op: Id, action: Action) -> Result<Option<Id>> {
        let expected = self.revision().await?;
        let saved = self.prepare_command_at(op, expected, action)?;
        self.transmit_command(&saved).await?.acknowledge().await
    }

    /// As the successor, consent to one owner transfer at the current revision.
    /// The current owner sends it in `Action::TransferOwner` within a minute.
    pub async fn accept_ownership(&mut self, op: Id) -> Result<Vec<u8>> {
        let revision = self.revision().await?;
        let acceptance = wire::Acceptance {
            group: self.group,
            op,
            successor: self.member,
            revision,
            expires: now()? + 60_000,
        };
        Ok(acceptance.signed_with(self.device)?)
    }

    pub fn prepare_command(&self, op: Id, action: Action) -> Result<PreparedCommand> {
        self.prepare_command_at(op, self.revision, action)
    }

    /// Bind a new edit to the revision the caller reviewed, even after reconnect.
    /// Use the original PreparedCommand for retries.
    pub fn prepare_command_at(
        &self,
        op: Id,
        expected: u64,
        mut action: Action,
    ) -> Result<PreparedCommand> {
        // Never send a limits set to a server that did not echo
        // `bot-limits-v1`: it could not keep it.
        if matches!(action, Action::SetBotLimits { .. }) && !self.transport.server_bot_limits {
            return Err(Error::UpdateRequired);
        }
        // Before this client heard a version, a newer one than the last is not
        // known to be wrong. The server checks it in any case.
        if expected < self.revision || (self.current && expected != self.revision) {
            return Err(Error::Stale);
        }
        names_fit(&self.transport, &action)?;
        match &mut action {
            Action::Create(_) => return Err(Error::Invalid),
            // Never send a personal kind to a server that did not echo
            // `personal-v0`: it could not record it.
            Action::RegisterPersonalBot { .. }
            | Action::WithdrawPersonalBot(_)
            | Action::PersonalRightsVersion { .. }
                if !self.transport.server_personal =>
            {
                return Err(Error::UpdateRequired)
            }
            Action::CreateChannel(s) | Action::UpdateChannel(_, s) => {
                s.normalize_roster().map_err(|e| match e {
                    spaces_core::Error::Limit => Error::Limit,
                    _ => Error::Invalid,
                })?;
                if !s.members.contains(&self.member) {
                    return Err(Error::Invalid);
                }
                if s.name.len() > spaces_core::MAX_LABEL_BYTES {
                    return Err(Error::InvalidName);
                }
            }
            _ => {}
        }
        let command = Mutation {
            op,
            revision: Some(expected),
            action,
        };
        let signed = command.signed_with(self.device, self.group, self.member, now()? + 60_000)?;
        // A server reads a signed command past one control frame only for a
        // channel's access list: a larger limits set could never commit, so
        // it is refused before anyone journals it.
        if matches!(command.action, Action::SetBotLimits { .. }) && signed.len() > wire::CONTROL {
            return Err(Error::Limit);
        }
        Ok(PreparedCommand {
            server: self.server,
            signed,
        })
    }

    fn verify_command(&self, saved: &PreparedCommand) -> Result<Mutation> {
        if saved.server != self.server {
            return Err(Error::Trust);
        }
        let (command, _) = Mutation::verify_record(
            &saved.signed,
            self.device.public_key(),
            Some(self.group),
            Some(self.member),
        )?;
        Ok(command)
    }

    /// Restore a command saved with [`PreparedCommand::record`] for this session.
    pub fn restore_command(&self, record: &[u8]) -> Result<PreparedCommand> {
        let (server, signed, meta, extension) = decode_record(record, COMMAND_RECORD)?;
        if meta.is_some() || extension.is_some() {
            return Err(Error::Invalid);
        }
        let saved = PreparedCommand { server, signed };
        self.verify_command(&saved)?;
        Ok(saved)
    }

    pub fn load_command(&self, path: &Path) -> Result<PreparedCommand> {
        let (server, signed, meta, extension) = load_record(path, COMMAND_RECORD)?;
        if meta.is_some() || extension.is_some() {
            return Err(Error::Invalid);
        }
        let saved = PreparedCommand { server, signed };
        self.verify_command(&saved)?;
        Ok(saved)
    }

    pub async fn transmit_command(
        &mut self,
        saved: &PreparedCommand,
    ) -> Result<CommandInFlight<'_>> {
        self.send_command("command", saved).await
    }

    /// Send a prepared `bot.limits.set` (`bot-limits-v1`) and read the
    /// owner's limits version after it. A resend of the same record answers
    /// from the server's receipt.
    pub async fn set_bot_limits(&mut self, saved: &PreparedCommand) -> Result<u64> {
        self.send_command("command", saved)
            .await?
            .limits_version()
            .await
    }

    /// The limits version a committed `bot.limits.set` answered, even after
    /// its signature expired. Never executes a missing command.
    pub async fn bot_limits_status(&mut self, saved: &PreparedCommand) -> Result<u64> {
        self.send_command("status", saved)
            .await?
            .limits_version()
            .await
    }

    /// Read an authorized receipt even after expiry. Never executes a missing command.
    pub async fn command_status(&mut self, saved: &PreparedCommand) -> Result<Option<Id>> {
        self.send_command("status", saved)
            .await?
            .acknowledge()
            .await
    }

    async fn send_command(
        &mut self,
        kind: &str,
        saved: &PreparedCommand,
    ) -> Result<CommandInFlight<'_>> {
        let command = self.verify_command(saved)?;
        let request = random()?;
        // A device that left meanwhile may still read its receipts, but only
        // after a sign-in as one that left.
        if self.reused && kind == "status" {
            self.sign_in_again().await?;
        }
        let transport = self.ready().await?;
        // The frame around the record takes less than 256 bytes.
        let body = if saved.signed.len() + 256 <= wire::CONTROL {
            vec![(1, bytes(&saved.signed))]
        } else if transport.large_commands {
            // The same signed record in parts: the server runs all of it or nothing.
            let digest = bytes(&<sha2::Sha256 as sha2::Digest>::digest(&saved.signed));
            let mut held = 0;
            for part in saved.signed.chunks(wire::COMMAND_PART) {
                let body = vec![(1, digest.clone()), (2, Uint(held)), (3, bytes(part))];
                let mut f = transport.exchange("command.part", pack(body), "ok").await?;
                held += part.len() as u64;
                if count(&mut f, 1)? != held {
                    return Err(Error::Invalid);
                }
            }
            vec![(2, digest)]
        } else {
            return Err(Error::Limit);
        };
        transport.write(kind, request, pack(body)).await?;
        Ok(CommandInFlight {
            transport: &mut self.transport,
            revision: &mut self.revision,
            request,
            command,
        })
    }
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Refresh the current Group settings and revision in one authorized read.
    pub async fn group_info(&mut self) -> Result<GroupInfo> {
        let mut f = self.ask("group.info", pack(vec![])).await?;
        let info = GroupInfo {
            name: f.text(1)?,
            revision: count(&mut f, 2)?,
            retention_days: count(&mut f, 3)?,
            members_can_add_channels: wire::flag(&mut f, 4)?,
            members_can_invite: wire::flag(&mut f, 5)?,
        };
        if spaces_core::read_label(&info.name).as_ref() != Ok(&info.name) {
            return Err(Error::Invalid);
        }
        self.advance_revision(info.revision)?;
        Ok(info)
    }

    /// Whether both client and server negotiated `read-sync`.
    pub fn supports_read_sync(&self) -> bool {
        self.transport.server_read_sync
    }

    /// PENDING architecture review (D7): whether both sides negotiated
    /// `personal-v0`, so bot kinds are read and recorded.
    pub fn supports_personal(&self) -> bool {
        self.transport.server_personal
    }

    /// Whether this connection's server echoed `unbounded-v1` (Stage W): a
    /// draft over the old caps may be sent on it.
    pub fn supports_unbounded(&self) -> bool {
        self.transport.server_unbounded
    }

    /// Whether this connection's server echoed `long-names-v1`: it takes
    /// names past the old limits (120 characters, 64 for roles).
    pub fn supports_long_names(&self) -> bool {
        self.transport.server_long_names
    }

    /// Whether this Group's server keeps roles and answer rights.
    pub fn supports_roles(&self) -> bool {
        self.transport.server_roles
    }

    /// Every role of the Group, at a revision no older than this session's.
    pub async fn roles(&mut self) -> Result<wire::roles::RoleList> {
        if !self.transport.server_roles {
            return Err(Error::UpdateRequired);
        }
        let list = if self.transport.server_role_pages {
            match self.read_role_pages().await {
                // The Group changed between two pages: read it once more.
                Err(Error::Stale) => self.read_role_pages().await?,
                result => result?,
            }
        } else {
            let f = self.ask("role.list", pack(vec![])).await?;
            wire::roles::RoleList::decode(f)?
        };
        self.advance_revision(list.revision)?;
        Ok(list)
    }

    /// Every role, page by page past the last role read, all at one
    /// revision: `Stale` when the Group changed between pages.
    async fn read_role_pages(&mut self) -> Result<wire::roles::RoleList> {
        use wire::roles::{RolePage, ROLE_PAGE};
        let mut roles: Vec<spaces_core::rights::Role> = Vec::new();
        let mut read_at = None;
        loop {
            let after = roles.last().map(|r| r.id);
            let f = self
                .ask("role.list", RolePage::request(after, ROLE_PAGE))
                .await?;
            let page = RolePage::decode(f, after, ROLE_PAGE)?;
            if *read_at.get_or_insert(page.revision) != page.revision {
                return Err(Error::Stale);
            }
            roles.extend(page.roles);
            if page.next.is_none() {
                return Ok(wire::roles::RoleList {
                    revision: page.revision,
                    roles,
                });
            }
        }
    }

    /// Whether the server keeps bot limits (`bot-limits-v1`).
    pub fn supports_bot_limits(&self) -> bool {
        self.transport.server_bot_limits
    }

    /// The limits of this member's own bots and their limits version
    /// (`bot.limits.read`). Only where the server echoed `bot-limits-v1`.
    pub async fn bot_limits(&mut self) -> Result<wire::bot_limits::BotLimits> {
        if !self.transport.server_bot_limits {
            return Err(Error::UpdateRequired);
        }
        let f = self.ask(wire::bot_limits::READ, pack(vec![])).await?;
        Ok(wire::bot_limits::BotLimits::from_fields(f)?)
    }

    /// A bot's answer right, as this member may see it.
    pub async fn answer_right(&mut self, bot: Id) -> Result<wire::roles::RightRead> {
        if !self.transport.server_roles {
            return Err(Error::UpdateRequired);
        }
        let f = self
            .ask("right.read", wire::roles::RightRead::request(bot))
            .await?;
        let read = wire::roles::RightRead::decode(f)?;
        self.advance_revision(read.revision)?;
        Ok(read)
    }

    /// Monotonically advance the member's synced read position in `channel`.
    /// Returns `Ok(None)` without sending a frame when the server did not
    /// advertise `read-sync` (falling back safely to local positions).
    pub async fn advance_read(&mut self, channel: Id, seq: u64) -> Result<Option<u64>> {
        if !self.supports_read_sync() {
            return Ok(None);
        }
        let mut f = self
            .ask(
                "read.advance",
                pack(vec![(1, bytes(&channel)), (2, Uint(seq))]),
            )
            .await?;
        let max_read = count(&mut f, 1)?;
        f.finish()?;
        Ok(Some(max_read))
    }

    /// One page of the caller's own active (or revoked) devices after `after`,
    /// and the new keys waiting for its approval. Follow `next` until absent.
    pub async fn devices(&mut self, after: Option<Id>, revoked: bool) -> Result<Devices> {
        self.devices_with(after, revoked, None).await
    }

    /// [`Self::devices`], with the waiting keys paged by ID after `requests`
    /// on a server that pages them; follow `requests_next` until absent. An
    /// older server lists only the newest, and `requests_next` stays absent.
    pub async fn devices_with(
        &mut self,
        after: Option<Id>,
        revoked: bool,
        requests: Option<Id>,
    ) -> Result<Devices> {
        let mut body = vec![(2, Uint(u64::from(revoked)))];
        if let Some(id) = after {
            body.push((1, bytes(&id)));
        }
        if let (true, Some(id)) = (self.transport.server_device_request_pages, requests) {
            body.push((3, bytes(&id)));
        }
        let mut f = self.ask("device.list", pack(body)).await?;
        let devices = f
            .array(1)?
            .into_iter()
            .map(|row| {
                let mut d = Fields::from_value(row)?;
                let device = Device {
                    id: d.fixed(1)?,
                    revoked: wire::flag(&mut d, 2)?,
                    current: wire::flag(&mut d, 3)?,
                    added_at: match d.optional(4) {
                        None => None,
                        Some(Uint(n)) if n <= wire::MAX => Some(n),
                        _ => return Err(Error::Invalid),
                    },
                };
                d.finish()?;
                Ok(device)
            })
            .collect::<Result<_>>()?;
        let requests = f
            .array(2)?
            .into_iter()
            .map(|row| {
                let mut q = Fields::from_value(row)?;
                let request = DeviceRequest {
                    id: q.fixed(1)?,
                    applicant: public(&mut q, 2)?,
                    expires: count(&mut q, 3)?,
                };
                q.finish()?;
                Ok(request)
            })
            .collect::<Result<_>>()?;
        let next = wire::optional_id(&mut f, 3)?;
        let requests_next = wire::optional_id(&mut f, 4)?;
        f.finish()?;
        Ok(Devices {
            devices,
            requests,
            next,
            requests_next,
        })
    }

    /// Moderators only: bots registered for members who have not approved
    /// them yet, as `(bot ID, name, owner member ID)`. Withdraw one with
    /// `Action::RemoveBot`.
    pub async fn pending_bots(&mut self) -> Result<Vec<(Id, String, Id)>> {
        match self.read_pending_bots().await {
            // The Group changed between two pages: read it once more.
            Err(Error::Stale) => self.read_pending_bots().await,
            result => result,
        }
    }

    async fn read_pending_bots(&mut self) -> Result<Vec<(Id, String, Id)>> {
        let paged = self.transport.large_rosters;
        let mut bots: Vec<(Id, String, Id)> = Vec::new();
        let mut read_at = None;
        loop {
            let mut body = Vec::new();
            if paged {
                body.push((2, Uint(ROSTER_PAGE)));
                body.extend(bots.last().map(|(id, ..)| (1, bytes(id))));
            }
            let mut f = self.ask("bot.pending", pack(body)).await?;
            let rows = f.array(1)?;
            let next = wire::optional_id(&mut f, 2)?;
            // A next page that brings nothing new could go on for ever.
            if rows.len() > ROSTER_PAGE as usize || (next.is_some() && rows.is_empty()) {
                return Err(Error::Invalid);
            }
            if paged {
                let revision = count(&mut f, 3)?;
                if *read_at.get_or_insert(revision) != revision {
                    return Err(Error::Stale);
                }
            }
            for row in rows {
                let mut p = Fields::from_value(row)?;
                let bot = (p.fixed(1)?, p.text(2)?, p.fixed(3)?);
                p.finish()?;
                if bots.last().is_some_and(|(last, ..)| *last >= bot.0) {
                    return Err(Error::Invalid);
                }
                bots.push(bot);
            }
            if next.is_none() {
                return Ok(bots);
            }
            if next != bots.last().map(|(id, ..)| *id) {
                return Err(Error::Invalid);
            }
        }
    }

    pub async fn pending(&mut self, after: Option<Id>) -> Result<Vec<Pending>> {
        let mut body = vec![(2, Uint(16))];
        if let Some(id) = after {
            body.push((1, bytes(&id)))
        }
        let mut f = self.ask("pending.list", pack(body)).await?;
        let rows = f.array(1)?;
        if rows.len() > 16 {
            return Err(Error::Invalid);
        }
        rows.into_iter()
            .map(|row| {
                let mut p = Fields::from_value(row)?;
                if p.text(2)? != "join" {
                    return Err(Error::Invalid);
                }
                Ok(Pending {
                    id: p.fixed(1)?,
                    display: p.text(3)?,
                    applicant: public(&mut p, 4)?,
                    expires: count(&mut p, 6)?,
                })
            })
            .collect()
    }

    pub fn prepare(&self, channel: Id, text: &str) -> Result<Draft> {
        self.prepare_mentioning(channel, text, Vec::new())
    }

    /// Sign a message that mentions these bots; each needs access to the
    /// channel. Clients from before bots see the text without the mentions.
    pub fn prepare_mentioning(&self, channel: Id, text: &str, mentions: Vec<Id>) -> Result<Draft> {
        self.prepare_as(random()?, now()?, channel, text, mentions)
    }

    /// The same with an ID and a time (Unix ms) of the caller's. Equal input
    /// is the same message to the server, also when no [`Outline`] of it is
    /// left. Never give one ID to two messages.
    pub fn prepare_as(
        &self,
        id: Id,
        created: u64,
        channel: Id,
        text: &str,
        mut mentions: Vec<Id>,
    ) -> Result<Draft> {
        mentions.sort_unstable();
        mentions.dedup();
        let message = Message {
            group: self.group,
            member: self.member,
            author: self.device.public_key(),
            id,
            channel,
            text: text.into(),
            created,
        };
        let signed = message.signed_with(self.device)?;
        Draft::sign(self.server, message, signed, mentions, None, self.device)
    }

    /// Recover only the original signed intent for this authenticated session.
    pub fn restore_draft(&self, record: &[u8], channel: Id, text: &str) -> Result<Draft> {
        let (server, signed, meta, extension) = decode_record(record, RECORD)?;
        let draft = Draft::open(server, signed, meta, extension)?;
        self.check_draft(&draft)?;
        if draft.message.channel != channel || draft.message.text != text {
            return Err(Error::Conflict);
        }
        Ok(draft)
    }

    /// The same prepared message again, from its [`Outline`] and the text this
    /// retry brings along. Other text is refused by the server once the
    /// message committed.
    pub fn rebuild_draft(&self, outline: Outline, channel: Id, text: &str) -> Result<Draft> {
        if outline.channel != channel {
            return Err(Error::Conflict);
        }
        outline.rebuild(self.author(), text)
    }

    /// Whether a history row is the message this device prepared as `outline`:
    /// the same signed record but for its text, which an outline does not hold.
    pub fn is_outlined(&self, outline: &Outline, row: &Row) -> bool {
        outline.is(&self.author(), row)
    }

    fn author(&self) -> outline::Author<'_, K> {
        outline::Author {
            server: self.server,
            group: self.group,
            member: self.member,
            bot: None,
            key: self.device,
        }
    }

    fn check_draft(&self, draft: &Draft) -> Result<()> {
        let m = &draft.message;
        if draft.server != self.server
            || m.group != self.group
            || m.author != self.device.public_key()
            || m.member != self.member
            || draft
                .meta
                .as_ref()
                .is_some_and(|(meta, _)| meta.bot.is_some())
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// If the reply is lost, discard the connection and retry this same draft
    /// after a fresh open. Never assign a new ID on an uncertain outcome.
    pub async fn transmit(&mut self, draft: &Draft) -> Result<InFlight<'_>> {
        self.transmit_guarded(draft, None).await
    }

    /// [`Self::transmit`] that commits only while the Group is at the
    /// `expected` revision (send field 8): else `Stale`, and nothing
    /// committed. `Unsupported` before anything is sent where the server did
    /// not echo `guarded-send-v1` ([`Self::guarded`]).
    pub async fn transmit_guarded(
        &mut self,
        draft: &Draft,
        expected: Option<u64>,
    ) -> Result<InFlight<'_>> {
        self.check_draft(draft)?;
        let request = random()?;
        let body = draft.send_body_at(expected);
        check_send_frame(self.group, &body, false)?;
        let transport = self.ready().await?;
        check_unbounded(transport, draft)?;
        check_guarded(transport, expected)?;
        transport.write("send", request, body).await?;
        Ok(InFlight {
            transport: &mut self.transport,
            request,
            id: draft.id(),
        })
    }

    pub async fn history(&mut self, channel: Id, before: Option<u64>) -> Result<History> {
        let f = self
            .ask("history", history_request(channel, before))
            .await?;
        let files = self.transport.server_files;
        decode_history(f, self.group, channel, before, files)
    }
}

fn history_request(channel: Id, before: Option<u64>) -> Vec<u8> {
    let mut body = vec![(1, bytes(&channel)), (3, Uint(12))];
    if let Some(seq) = before {
        body.push((2, Uint(seq)))
    }
    pack(body)
}

/// One message, its annotation and its mentions extension, each checked
/// against the others. An extension needs the annotation it extends.
pub(crate) fn verified_extended(
    signed: &[u8],
    meta: Option<Vec<u8>>,
    extension: Option<Vec<u8>>,
) -> Result<(Message, Option<Meta>, Option<Extension>)> {
    let (message, digest) = Message::verify(signed)?;
    let (meta, extension) = match (meta, extension) {
        (None, None) => (None, None),
        (Some(raw), None) => (Some(Meta::verify(&raw, &message, digest)?), None),
        (Some(raw), Some(ext)) => {
            let meta = Meta::verify(&raw, &message, digest)?;
            let ext = Extension::verify(&ext, &message, digest, &raw, &meta)?;
            (Some(meta), Some(ext))
        }
        (None, Some(_)) => return Err(Error::Invalid),
    };
    Ok((message, meta, extension))
}

/// An optional bytes field.
pub(crate) fn optional_bytes(f: &mut Fields, n: u64) -> Result<Option<Vec<u8>>> {
    match f.optional(n) {
        None => Ok(None),
        Some(Bytes(raw)) => Ok(Some(raw)),
        Some(_) => Err(Error::Invalid),
    }
}

/// With `files-v1` a page may hold fewer rows than asked, so that each fits
/// one frame, and its rows carry file records (field 7).
pub(crate) fn decode_history(
    mut f: Fields,
    group: Id,
    channel: Id,
    before: Option<u64>,
    files: bool,
) -> Result<History> {
    let head = count(&mut f, 3)?;
    // Sequences up to the floor were purged by retention.
    let floor = match f.optional(5) {
        None => 0,
        Some(Uint(n)) if n <= head => n,
        _ => return Err(Error::Invalid),
    };
    let data = f.array(1)?;
    if data.len() > 12 || count(&mut f, 4)? != 1 {
        return Err(Error::Invalid);
    }
    let mut expected = head.min(before.unwrap_or(wire::MAX).saturating_sub(1));
    let full = expected.saturating_sub(floor).min(12);
    let size = data.len() as u64;
    if size != full && !(files && size >= 1 && size < full) {
        return Err(Error::Invalid);
    }
    let mut rows = Vec::new();
    for item in data {
        let mut row = Fields::from_value(item)?;
        let seq = count(&mut row, 1)?;
        let committed = count(&mut row, 2)?;
        let meta = match row.optional(4) {
            None => None,
            Some(Bytes(raw)) => Some(raw),
            Some(_) => return Err(Error::Invalid),
        };
        let signed = row.bytes(3)?;
        let extension = optional_bytes(&mut row, 5)?;
        let body = body::verified_body(&signed, optional_bytes(&mut row, 6)?)?;
        let record = match (files, row.optional(7)) {
            (_, None) => None,
            (true, Some(Bytes(raw))) => Some(raw),
            _ => return Err(Error::Invalid),
        };
        let attached = files::verified_files(&signed, record)?;
        let (message, meta, extension) = verified_extended(&signed, meta, extension)?;
        if seq == 0 || seq != expected || message.group != group || message.channel != channel {
            return Err(Error::Invalid);
        }
        rows.push(Row {
            message,
            meta,
            extension,
            files: attached,
            body,
            seq,
            committed,
        });
        expected -= 1;
    }
    Ok(History { rows, head, floor })
}
