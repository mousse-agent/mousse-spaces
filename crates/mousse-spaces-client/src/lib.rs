//! One ordered, enrolled profile. The host supplies its own Tokio runtime,
//! private root and signing handles. Dropping the profile releases the database.
mod groups;
/// The permission methods this client implements at all (`permissionMethods`).
pub use groups::PERMISSION_METHODS;
mod paths;
mod profile;
mod scrub;

pub use groups::{preview_hosted_join, Owed, Watch};
pub use mousse_net_core::identity::{RawSignature, SignerError};
pub use profile::{Enrollment, HostedKeyStore, PrivateServer, Profile};
use serde::Deserialize;
use serde_json::Value;
use spaces_client::Error;
pub use spaces_client::{Address, Connections, Endpoint, Reach, Trust};
pub use spaces_core::{
    wire::{Purpose, SpaceRecord, SpaceSigner},
    Id, PublicKey,
};
use std::time::Duration;

/// The most bytes of one operation's input. Who a channel is for grows with
/// the Group, so this guards memory only: it is over a million people.
pub const LIMIT: usize = 64 << 20;
/// The most bytes of one frame between the helper and its parent.
pub const FRAME: usize = 262_144;
const INVALID: Failure = Failure("invalid_request");
const DENIED: Failure = Failure("access_denied");
const STORAGE: Failure = Failure("storage_unavailable");
const FULL: Failure = Failure("limit");
const UNAVAILABLE: Failure = Failure("unavailable");
/// The server answers, and has a fault of its own. Told as [`UNAVAILABLE`]:
/// `STORAGE` is about this device's files.
const FAULT: Failure = Failure("fault");
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure(&'static str);
pub type Result<T> = std::result::Result<T, Failure>;

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match error {
            Error::Denied => DENIED,
            Error::Trust => Self("trust_failed"),
            Error::Limit => FULL,
            Error::Stale => Self("stale_revision"),
            Error::InvalidName => Self("invalid_name"),
            Error::Busy => Self("busy"),
            Error::Conflict => Self("id_conflict"),
            Error::Pairing => Self("pairing_failed"),
            Error::UpdateRequired => Self("update_required"),
            Error::ServerUpdateRequired => Self("server_update_required"),
            Error::ResetRequired => Self("reset_required"),
            Error::ReadersNotReady => Self("readers_not_ready"),
            Error::ReadersChanged => Self("readers_changed"),
            Error::Blocked => Self("blocked_address"),
            Error::Request => INVALID,
            Error::Gone => Self("gone"),
            Error::QuestionChanged => Self("question_changed"),
            Error::QuestionRemoved => Self("question_removed"),
            Error::QuestionAnswered => Self("question_answered"),
            Error::Outbox => STORAGE,
            // Named refusals reach only `groups.account`, which keeps them
            // (`groups::account`); every other operation answers as before.
            Error::Account(_) => DENIED,
            Error::Unsupported => Self("unsupported"),
            Error::PassRequired => profile::PASS_REQUIRED,
            Error::StorageUnavailable => FAULT,
            _ => UNAVAILABLE,
        }
    }
}
impl From<rusqlite::Error> for Failure {
    fn from(_: rusqlite::Error) -> Self {
        STORAGE
    }
}

impl Failure {
    pub fn code(self) -> &'static str {
        if self == FAULT {
            return UNAVAILABLE.0;
        }
        self.0
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Failure {}

fn object<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    if !raw.trim_start().starts_with('{') {
        return Err(INVALID);
    }
    serde_json::from_str(raw).map_err(|_| INVALID)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum Operation {
    #[serde(rename = "groups.list")]
    List,
    #[serde(rename = "groups.info")]
    Info,
    #[serde(rename = "groups.channels.info")]
    ChannelInfo,
    #[serde(rename = "groups.audience")]
    Audience,
    #[serde(rename = "groups.features")]
    Features,
    #[serde(rename = "groups.roles.list")]
    RolesList,
    #[serde(rename = "groups.roles.save")]
    RolesSave,
    #[serde(rename = "groups.roles.remove")]
    RolesRemove,
    #[serde(rename = "groups.rights.read")]
    RightsRead,
    #[serde(rename = "groups.rights.save")]
    RightsSave,
    #[serde(rename = "groups.rights.agree")]
    RightsAgree,
    #[serde(rename = "groups.receipts.list")]
    ReceiptsList,
    #[serde(rename = "groups.private.channels")]
    PrivateChannels,
    #[serde(rename = "groups.private.list")]
    PrivateList,
    #[serde(rename = "groups.private.start")]
    PrivateStart,
    #[serde(rename = "groups.private.open")]
    PrivateOpen,
    #[serde(rename = "groups.private.history")]
    PrivateHistory,
    #[serde(rename = "groups.private.send")]
    PrivateSend,
    #[serde(rename = "groups.private.people")]
    PrivatePeople,
    #[serde(rename = "groups.private.preview")]
    PrivatePreview,
    #[serde(rename = "groups.private.status")]
    PrivateStatus,
    #[serde(rename = "groups.requests.list")]
    RequestsList,
    #[serde(rename = "groups.requests.cancel")]
    RequestsCancel,
    #[serde(rename = "groups.requests.confirm")]
    RequestsConfirm,
    #[serde(rename = "groups.requests.mine")]
    RequestsMine,
    #[serde(rename = "groups.approvals.list")]
    ApprovalsList,
    #[serde(rename = "groups.approvals.decide")]
    ApprovalsDecide,
    #[serde(rename = "groups.approvals.revise")]
    ApprovalsRevise,
    #[serde(rename = "groups.approvals.end")]
    ApprovalsEnd,
    /// Desktop only: the bot's draft for a card, asked with
    /// `groups.approvals.draft.needed`.
    #[serde(rename = "groups.approvals.draft.context")]
    ApprovalsDraftContext,
    #[serde(rename = "groups.approvals.draft.supply")]
    ApprovalsDraftSupply,
    #[serde(rename = "groups.approvals.draft.fail")]
    ApprovalsDraftFail,
    /// Desktop only: the trusted runtime's request source.
    #[serde(rename = "groups.owner.requests")]
    OwnerRequests,
    #[serde(rename = "groups.owner.commit")]
    OwnerCommit,
    #[serde(rename = "groups.owner.journal.read")]
    OwnerJournalRead,
    #[serde(rename = "groups.owner.journal.append")]
    OwnerJournalAppend,
    #[serde(rename = "groups.owner.receipts")]
    OwnerReceipts,
    #[serde(rename = "groups.owner.receipts.record")]
    OwnerReceiptsRecord,
    #[serde(rename = "groups.owner.publication.lookup")]
    OwnerPublicationLookup,
    #[serde(rename = "groups.owner.publication.commit")]
    OwnerPublicationCommit,
    #[serde(rename = "groups.owner.current")]
    OwnerCurrent,
    #[serde(rename = "groups.owner.verified")]
    OwnerVerified,
    #[serde(rename = "groups.wake.take")]
    WakeTake,
    #[serde(rename = "groups.wake.verified")]
    WakeVerified,
    #[serde(rename = "groups.wake.open")]
    WakeOpen,
    #[serde(rename = "groups.owner.tools.observe")]
    OwnerToolsObserve,
    #[serde(rename = "groups.owner.session")]
    OwnerSession,
    /// Desktop only: who may read a bot's receipts.
    #[serde(rename = "groups.owner.access")]
    OwnerAccess,
    /// Desktop only: the trusted runtime records one receipt.
    #[serde(rename = "groups.owner.receipt")]
    OwnerReceipt,
    /// PENDING review (D7). Desktop only, self-hosted Groups.
    #[serde(rename = "groups.personal.list")]
    PersonalList,
    #[serde(rename = "groups.personal.add")]
    PersonalAdd,
    #[serde(rename = "groups.personal.status")]
    PersonalStatus,
    /// PENDING review (mousse #4323): the desktop service's calls for a
    /// paired phone's request, with its verified binding.
    #[serde(rename = "groups.personal.phone.reserve")]
    PhonePersonalReserve,
    #[serde(rename = "groups.personal.phone.confirm")]
    PhonePersonalConfirm,
    #[serde(rename = "groups.personal.phone.end")]
    PhonePersonalEnd,
    #[serde(rename = "groups.personal.phone.expire")]
    PhonePersonalExpire,
    #[serde(rename = "groups.personal.phone.status")]
    PhonePersonalStatus,
    #[serde(rename = "groups.personal.phone.pending")]
    PhonePersonalPending,
    #[serde(rename = "groups.personal.phone.revoke")]
    PhonePersonalRevoke,
    #[serde(rename = "groups.private.drafts.list")]
    PrivateDraftsList,
    #[serde(rename = "groups.private.drafts.save")]
    PrivateDraftsSave,
    #[serde(rename = "groups.open")]
    Open,
    #[serde(rename = "groups.send")]
    Send,
    /// Files in channel messages (`files-v1`).
    #[serde(rename = "groups.files.begin")]
    FilesBegin,
    #[serde(rename = "groups.files.part")]
    FilesPart,
    #[serde(rename = "groups.files.read")]
    FilesRead,
    #[serde(rename = "groups.invite")]
    Invite,
    #[serde(rename = "groups.pending.list")]
    PendingList,
    #[serde(rename = "groups.pending.decide")]
    PendingDecide,
    #[serde(rename = "groups.commands.status")]
    CommandStatus,
    #[serde(rename = "groups.channels.create")]
    ChannelCreate,
    #[serde(rename = "groups.channels.update")]
    ChannelUpdate,
    #[serde(rename = "groups.history")]
    History,
    /// Whole messages by their IDs.
    #[serde(rename = "groups.messages.get")]
    MessagesGet,
    /// This member read a list up to a number.
    #[serde(rename = "groups.messages.read")]
    MessagesRead,
    #[serde(rename = "groups.messages.edit")]
    MessagesEdit,
    #[serde(rename = "groups.messages.remove")]
    MessagesRemove,
    /// The reply that answers a question.
    #[serde(rename = "groups.messages.answer")]
    MessagesAnswer,
    #[serde(rename = "groups.react")]
    React,
    #[serde(rename = "groups.permissions")]
    Permissions,
    #[serde(rename = "groups.retention")]
    Retention,
    #[serde(rename = "groups.channels.posting")]
    ChannelPosting,
    #[serde(rename = "groups.channels.mute")]
    ChannelMute,
    #[serde(rename = "groups.leave")]
    Leave,
    #[serde(rename = "groups.delete")]
    Delete,
    #[serde(rename = "groups.transfer.offer")]
    TransferOffer,
    #[serde(rename = "groups.transfer.pending")]
    TransferPending,
    #[serde(rename = "groups.transfer.accept")]
    TransferAccept,
    #[serde(rename = "groups.transfer.status")]
    TransferStatus,
    #[serde(rename = "groups.join.preview")]
    JoinPreview,
    #[serde(rename = "groups.join")]
    Join,
    #[serde(rename = "groups.join.status")]
    JoinStatus,
    #[serde(rename = "groups.join.cancel")]
    JoinCancel,
    #[serde(rename = "groups.create")]
    Create,
    #[serde(rename = "groups.create.status")]
    CreateStatus,
    #[serde(rename = "groups.pass.supply")]
    PassSupply,
    #[serde(rename = "groups.issuers.set")]
    IssuersSet,
    /// The host reads names past the old limits (`long-names-v1`).
    #[serde(rename = "groups.names")]
    Names,
    /// The host's readers take approval cards or personal bot text past the
    /// old caps: announced in each Group's owner stream at its next watch,
    /// as `hello` `abilities` and [`Profile::declare_abilities`] do.
    #[serde(rename = "groups.abilities")]
    Abilities,
    #[serde(rename = "groups.devices")]
    Devices,
    /// Account devices: registration, tickets and sign-out.
    #[serde(rename = "groups.account")]
    Account,
    /// The private servers a person added from links: list and remove.
    #[serde(rename = "groups.servers.list")]
    ServersList,
    #[serde(rename = "groups.servers.remove")]
    ServersRemove,
    /// Review reaches a link's server and saves nothing; trust keeps it.
    #[serde(rename = "groups.server.review")]
    ServerReview,
    #[serde(rename = "groups.server.trust")]
    ServerTrust,
    #[serde(rename = "groups.protect")]
    Protect,
    #[serde(rename = "groups.connect")]
    Connect,
    #[serde(rename = "groups.confirm")]
    Confirm,
    #[serde(rename = "groups.status")]
    Status,
    #[serde(rename = "groups.bots.prepare")]
    BotsPrepare,
    #[serde(rename = "groups.bots.register")]
    BotsRegister,
    #[serde(rename = "groups.bots.approve")]
    BotsApprove,
    #[serde(rename = "groups.bots.remove")]
    BotsRemove,
    #[serde(rename = "groups.bots.look")]
    BotsLook,
    #[serde(rename = "groups.picture.read")]
    PictureRead,
    #[serde(rename = "groups.picture.set")]
    PictureSet,
    #[serde(rename = "groups.bots.list")]
    BotsList,
    #[serde(rename = "groups.bots.pending")]
    BotsPending,
    #[serde(rename = "groups.bots.mentions")]
    BotsMentions,
    #[serde(rename = "groups.bots.reply")]
    BotsReply,
    #[serde(rename = "groups.bots.reply.status")]
    BotsReplyStatus,
    #[serde(rename = "groups.bots.check")]
    BotsCheck,
    #[serde(rename = "groups.hosted.sync")]
    HostedSync,
    #[serde(rename = "groups.hosted.clear")]
    HostedClear,
}

/// Operations that go through one of the profile's private servers. A profile
/// with only hosted Groups does not advertise them.
pub const PRIVATE_ONLY: [&str; 8] = [
    "groups.protect",
    "groups.connect",
    "groups.confirm",
    "groups.status",
    "groups.bots.prepare",
    "groups.bots.approve",
    // Offered only for self-hosted Groups (local-parity); the other owner
    // methods left this list so hosted-only profiles list them (activate).
    "groups.owner.access",
    "groups.owner.receipt",
];

/// Every operation, advertised by `hello`.
pub const CAPABILITIES: [&str; 136] = [
    "groups.list",
    "groups.info",
    "groups.channels.info",
    "groups.audience",
    "groups.features",
    "groups.roles.list",
    "groups.roles.save",
    "groups.roles.remove",
    "groups.rights.read",
    "groups.rights.save",
    "groups.rights.agree",
    "groups.receipts.list",
    "groups.personal.list",
    "groups.personal.add",
    "groups.personal.status",
    "groups.personal.phone.reserve",
    "groups.personal.phone.confirm",
    "groups.personal.phone.end",
    "groups.personal.phone.expire",
    "groups.personal.phone.status",
    "groups.personal.phone.pending",
    "groups.personal.phone.revoke",
    "groups.private.channels",
    "groups.private.list",
    "groups.private.start",
    "groups.private.open",
    "groups.private.history",
    "groups.private.send",
    "groups.private.people",
    "groups.private.preview",
    "groups.private.status",
    "groups.requests.list",
    "groups.requests.cancel",
    "groups.requests.confirm",
    "groups.requests.mine",
    "groups.approvals.list",
    "groups.approvals.decide",
    "groups.approvals.revise",
    "groups.approvals.end",
    "groups.approvals.draft.context",
    "groups.approvals.draft.supply",
    "groups.approvals.draft.fail",
    "groups.owner.requests",
    "groups.owner.commit",
    "groups.owner.journal.read",
    "groups.owner.journal.append",
    "groups.owner.tools.observe",
    "groups.owner.session",
    "groups.owner.access",
    "groups.owner.receipt",
    "groups.roles",
    "groups.rights.answer",
    "groups.bots.reply.checked",
    // `groups.bots.reply` takes `expectedRevision`; a Group whose server
    // did not echo `guarded-send-v1` answers it `unsupported`.
    "groups.bots.reply.guarded",
    "groups.open",
    "groups.send",
    "groups.send.mentions",
    "groups.send.recoverable",
    // Files (`files-v1`); `groups.features` lists them per Group.
    "groups.files.begin",
    "groups.files.part",
    "groups.files.read",
    "groups.invite",
    "groups.pending.list",
    "groups.pending.decide",
    "groups.commands.status",
    "groups.channels.create",
    "groups.channels.update",
    "groups.history",
    // These come together. `groups.features` lists them per Group.
    "groups.messages.get",
    "groups.messages.read",
    "groups.messages.edit",
    "groups.messages.remove",
    "groups.messages.answer",
    "groups.bots.check",
    "groups.react",
    "groups.permissions",
    "groups.join.preview",
    "groups.join",
    "groups.join.status",
    "groups.join.cancel",
    "groups.create",
    "groups.create.status",
    "groups.pass.supply",
    "groups.issuers.set",
    "groups.watch",
    "groups.unwatch",
    "groups.devices",
    "groups.account",
    "groups.servers.list",
    "groups.servers.remove",
    "groups.server.review",
    "groups.server.trust",
    "groups.protect",
    "groups.connect",
    "groups.confirm",
    "groups.status",
    "groups.bots.prepare",
    "groups.bots.register",
    "groups.bots.approve",
    "groups.bots.remove",
    "groups.bots.look",
    "groups.picture.read",
    "groups.picture.set",
    "groups.messages.sent",
    "groups.bots.list",
    "groups.bots.pending",
    "groups.bots.mentions",
    "groups.bots.reply",
    "groups.bots.reply.status",
    "groups.bots.asks",
    "groups.retention",
    "groups.channels.posting",
    "groups.channels.mute",
    "groups.leave",
    "groups.delete",
    "groups.transfer.offer",
    "groups.transfer.pending",
    "groups.transfer.accept",
    "groups.transfer.status",
    "groups.hosted.sync",
    "groups.hosted.clear",
    "groups.reply.parts",
    // Every `groups.watch` reply carries `limits: {unbounded, longBody}`, and a
    // send past the old caps goes where that connection's server allows it
    // (docs/groups-wire-caps.md 9.3). One name for Stages W and L.
    "groups.limits",
    // `groups.names {"long":true}`: the host reads names of any length, and
    // connections opened from then on declare `long-names-v1`.
    "groups.names",
    // `groups.abilities {"abilities":[...]}` declares what the host's readers
    // take past old caps (owner device abilities), as `hello` `abilities`.
    "groups.abilities",
    // `groups.watch` understands `uncapped: true`: the reply's
    // `uncapped: {approvals, botText}` and `groups.changed` reason `uncapped`.
    "groups.uncapped",
    "groups.request.parts",
    "groups.owner.publication.lookup",
    "groups.owner.publication.commit",
    "groups.owner.receipts",
    "groups.owner.receipts.record",
    "groups.owner.current",
    "groups.owner.verified",
    "groups.wake.take",
    "groups.wake.verified",
    "groups.wake.open",
];

impl Profile {
    /// Raise an approval card for each new request that reached this
    /// owner's personal bot in one of `group`'s private conversations
    /// (`conversation` only, or all), exactly once per request. The desktop
    /// runner calls it when a watch reports a private change and when a
    /// watch starts; the cards' `groups.changed` notices come with
    /// [`Profile::take_events`]. Returns how many cards were raised; a
    /// Group that cannot be checked now raises none and is scanned again
    /// next time.
    pub async fn raise_approvals(&mut self, group: &str, conversation: Option<&str>) -> usize {
        let only = match conversation.map(profile::fixed::<16>) {
            Some(Ok(id)) => Some(id),
            Some(Err(_)) => return 0,
            None => None,
        };
        tokio::time::timeout(
            Duration::from_secs(60),
            Box::pin(groups::raise_approvals(self, group, only)),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0)
    }

    /// Announce again every draft job still waiting for this owner's desktop
    /// (`groups.approvals.draft.needed`, with [`Profile::take_events`]), in
    /// each Group this session reaches. The desktop runner calls it after
    /// the hello, so a restart needs no watch. Bounded: a Group not read in
    /// time is announced by its next watch or list.
    pub async fn announce_drafts(&mut self) {
        let handles: Vec<String> = self.groups.iter().map(|g| g.handle.clone()).collect();
        let all = async {
            for handle in &handles {
                let _ = Box::pin(groups::announce_drafts(self, handle)).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(20), all).await;
    }

    /// The Group handle a watch of `handle` runs under: a discovered hosted
    /// Group's listed handle names its binding once this device enrolled.
    pub fn watched_handle(&self, handle: &str) -> String {
        groups::bound_handle(self, handle)
    }

    /// Start a `groups.watch`: subscribe to channels of one Group from their
    /// current heads. Drive the returned [`Watch`] for `groups.changed` events.
    pub async fn watch(&mut self, input: &str) -> Result<(Value, Watch)> {
        if input.len() >= LIMIT {
            return Err(FULL);
        }
        tokio::time::timeout(
            Duration::from_secs(30),
            Box::pin(groups::watch(self, input)),
        )
        .await
        .map_err(|_| UNAVAILABLE)?
    }

    /// [`Profile::watch`] that answers as soon as its events come. The answer
    /// leaves out an `uncapped` that is not read yet: it comes as a notice,
    /// always. Pass each [`Owed`] to [`Profile::settle`], in order, between
    /// requests.
    pub async fn start_watch(&mut self, input: &str) -> Result<(Value, Watch, Vec<Owed>)> {
        if input.len() >= LIMIT {
            return Err(FULL);
        }
        tokio::time::timeout(
            Duration::from_secs(30),
            Box::pin(groups::start_watch(self, input)),
        )
        .await
        .map_err(|_| UNAVAILABLE)?
    }

    /// Do one thing a started watch still owes its Group. Gives a notice for
    /// that watch's events: `uncapped`, when the watch asked for it, also when
    /// it could not be read (the old caps). Others come with
    /// [`Profile::take_events`]. What cannot be done now ends nothing: the
    /// Group's next watch owes it again.
    pub async fn settle(&mut self, owed: &Owed) -> Option<Value> {
        match owed {
            Owed::Removals { group } => {
                Box::pin(groups::settle_removals(self, group)).await;
                None
            }
            Owed::Abilities { group, asked } => {
                let now = Box::pin(groups::settle_abilities(self, group)).await;
                asked.then(|| groups::uncapped_notice(group, &groups::gates(now)))
            }
            Owed::Cards { group } => {
                self.raise_approvals(group, None).await;
                None
            }
        }
    }

    /// Whether this profile keeps a connection to each Group between requests.
    /// Take it once: it works while a request runs, on any thread.
    pub fn connections(&self) -> Connections {
        self.connections.clone()
    }

    /// Accept one JSON input object and return its result without an IPC envelope.
    /// Run on a Tokio worker with I/O and timers enabled. Explicitly retry
    /// uncertain sends with their original clientMessageId.
    pub async fn request(&mut self, op: Operation, input: &str) -> Result<Value> {
        if input.len() >= LIMIT {
            return Err(FULL);
        }
        tokio::runtime::Handle::try_current().map_err(|_| UNAVAILABLE)?;
        // The caller bounds its own frames. A roster has no fixed size.
        tokio::time::timeout(
            Duration::from_secs(30),
            // Keep the large operation state off the caller's stack.
            Box::pin(groups::dispatch(self, op, input)),
        )
        .await
        .map_err(|_| UNAVAILABLE)?
    }
}

/// Whether a `groups.rights.read` input asks for the runner's view of a
/// personal bot's sealed record (`includeRunner`), whatever its value: the
/// desktop's alone, refused to the phone.
pub fn runner_asked(input: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(input)
        .ok()
        .is_some_and(|v| v.get("includeRunner").is_some())
}

#[cfg(test)]
mod runner_tests {
    #[test]
    fn the_runner_view_is_recognized_whatever_its_value() {
        assert!(super::runner_asked(
            r#"{"groupId":"g","botId":"b","includeRunner":true}"#
        ));
        assert!(super::runner_asked(
            r#"{"groupId":"g","botId":"b","includeRunner":false}"#
        ));
        assert!(!super::runner_asked(r#"{"groupId":"g","botId":"b"}"#));
    }
}

#[cfg(test)]
mod capability_tests {
    use super::CAPABILITIES;

    /// docs/groups-wire-caps.md 9.3-9.4: one name for both stages, and every
    /// name unique and in the format every desktop accepts. There is no count
    /// limit: desktops and Android check names, not how many there are.
    #[test]
    fn groups_limits_is_one_name_and_every_name_is_well_formed() {
        let limits = CAPABILITIES.iter().filter(|c| **c == "groups.limits");
        assert_eq!(limits.count(), 1);
        assert!(!CAPABILITIES
            .iter()
            .any(|c| c.contains("unbounded") || c.contains("long") || c.contains('-')));
        let mut unique = CAPABILITIES.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), CAPABILITIES.len());
        // Markers for what older clients refuse: the watch `uncapped`
        // opt-in, and the `groups.abilities` op.
        for marker in ["groups.uncapped", "groups.abilities"] {
            assert_eq!(CAPABILITIES.iter().filter(|c| **c == marker).count(), 1);
        }
        for c in CAPABILITIES {
            let mut parts = c.split('.');
            assert_eq!(parts.next(), Some("groups"), "{c}");
            assert!(c.len() <= 64, "{c}");
            for part in parts {
                let mut chars = part.chars();
                assert!(
                    chars.next().is_some_and(|ch| ch.is_ascii_lowercase()),
                    "{c}"
                );
                assert!(
                    chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'),
                    "{c}"
                );
            }
        }
    }
}
