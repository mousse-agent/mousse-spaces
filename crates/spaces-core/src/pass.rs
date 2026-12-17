//! The Space pass a Mousse Plus issuer signs for one device, Space and node
//! boot (`spec/pass.md`). A managed node verifies it against pinned issuer
//! keys; a standalone server never accepts one.

use crate::{wire::MAX, Id};
use mousse_net_core::cbor::{encode, FieldError, Fields, Value};
pub use mousse_net_core::relay_hosted::records::{
    issuer_key_id, IssuerKeyId, IssuerKeys, SignedEnvelope,
};
use std::fmt;

/// Key 1 of every pass record.
pub const PASS_DOMAIN: &str = "mousse-spaces-pass-v1";
/// Longest accepted window, `expires − issuedAt`, in milliseconds.
pub const MAX_LIFETIME_MS: u64 = 600_000;
/// How far `issuedAt` may lie ahead of the verifier's clock, in milliseconds.
pub const MAX_SKEW_MS: u64 = 30_000;
/// Longest purpose string, in bytes.
pub const PURPOSE_MAX: usize = 32;
/// Largest encoded envelope a node reads.
pub const ENVELOPE_MAX: usize = 1024;

pub type Hash = [u8; 32];

/// Key 12.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Full,
    ReadOnly,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::ReadOnly => "read_only",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "full" => Some(Mode::Full),
            "read_only" => Some(Mode::ReadOnly),
            _ => None,
        }
    }
}

/// Key 13: `{1: members, 2: storageBytes, 3: historyDays}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassLimits {
    pub members: u64,
    pub storage_bytes: u64,
    /// Zero keeps all history.
    pub history_days: u64,
}

/// The decoded pass record (keys 1–19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacePass {
    pub issuer_key_id: IssuerKeyId,
    pub pass_id: Id,
    pub space_id: Id,
    pub node_id: Hash,
    pub epoch: u64,
    pub person_ref: Hash,
    pub device_key_hash: Hash,
    pub purpose: String,
    /// Unix milliseconds.
    pub issued_at: u64,
    /// Unix milliseconds.
    pub expires: u64,
    pub mode: Mode,
    pub limits: PassLimits,
    pub policy_version: u64,
    pub creation_op_id: Option<Id>,
    pub endpoint_ref: Hash,
    pub boot_id: Id,
    /// Key 18: the invite a `join` pass is for; present exactly for `join`.
    pub invite_id: Option<Id>,
    /// Key 19: SHA-256 of the registered bot's SEC1 key; present exactly for `bot`.
    pub bot_key_hash: Option<Hash>,
}

/// Why a pass was refused. `code` is stable and used by the vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassError {
    Malformed,
    Domain,
    UnknownIssuer,
    Signature,
    Node,
    Boot,
    Epoch,
    Purpose,
    Device,
    NotYetValid,
    Expired,
    Lifetime,
    Operation,
}

impl PassError {
    pub fn code(self) -> &'static str {
        match self {
            PassError::Malformed => "malformed",
            PassError::Domain => "domain",
            PassError::UnknownIssuer => "unknown_issuer",
            PassError::Signature => "signature",
            PassError::Node => "node",
            PassError::Boot => "boot",
            PassError::Epoch => "epoch",
            PassError::Purpose => "purpose",
            PassError::Device => "device",
            PassError::NotYetValid => "not_yet_valid",
            PassError::Expired => "expired",
            PassError::Lifetime => "lifetime",
            PassError::Operation => "operation",
        }
    }
}

impl fmt::Display for PassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for PassError {}

impl From<FieldError> for PassError {
    fn from(_: FieldError) -> Self {
        PassError::Malformed
    }
}

/// What the verifying node expects. All times are explicit.
#[derive(Clone, Copy, Debug)]
pub struct Expect<'a> {
    pub node_id: &'a Hash,
    pub boot_id: &'a Id,
    /// The node's current assignment epoch for `space_id`.
    pub epoch: u64,
    pub purpose: &'a str,
    /// SHA-256 of the SEC1 device key that proved possession.
    pub device_key_hash: &'a Hash,
    /// Unix milliseconds on the node's clock.
    pub now: u64,
}

fn bounded(f: &mut Fields, key: u64) -> Result<u64, PassError> {
    let v = f.uint(key)?;
    if v > MAX {
        return Err(PassError::Malformed);
    }
    Ok(v)
}

fn optional_fixed<const N: usize>(f: &mut Fields, key: u64) -> Result<Option<[u8; N]>, PassError> {
    match f.optional(key) {
        None => Ok(None),
        Some(Value::Bytes(b)) => Ok(Some(
            <[u8; N]>::try_from(b.as_slice()).map_err(|_| PassError::Malformed)?,
        )),
        Some(_) => Err(PassError::Malformed),
    }
}

impl SpacePass {
    /// The canonical record bytes the issuer signs.
    pub fn encode(&self) -> Vec<u8> {
        use Value::*;
        let mut m = vec![
            (1, Text(PASS_DOMAIN.into())),
            (2, Bytes(self.issuer_key_id.to_vec())),
            (3, Bytes(self.pass_id.to_vec())),
            (4, Bytes(self.space_id.to_vec())),
            (5, Bytes(self.node_id.to_vec())),
            (6, Uint(self.epoch)),
            (7, Bytes(self.person_ref.to_vec())),
            (8, Bytes(self.device_key_hash.to_vec())),
            (9, Text(self.purpose.clone())),
            (10, Uint(self.issued_at)),
            (11, Uint(self.expires)),
            (12, Text(self.mode.as_str().into())),
            (
                13,
                Map(vec![
                    (1, Uint(self.limits.members)),
                    (2, Uint(self.limits.storage_bytes)),
                    (3, Uint(self.limits.history_days)),
                ]),
            ),
            (14, Uint(self.policy_version)),
        ];
        if let Some(op) = self.creation_op_id {
            m.push((15, Bytes(op.to_vec())));
        }
        m.push((16, Bytes(self.endpoint_ref.to_vec())));
        m.push((17, Bytes(self.boot_id.to_vec())));
        if let Some(invite) = self.invite_id {
            m.push((18, Bytes(invite.to_vec())));
        }
        if let Some(bot) = self.bot_key_hash {
            m.push((19, Bytes(bot.to_vec())));
        }
        encode(&Map(m))
    }

    /// Decode record bytes strictly: canonical CBOR, no unknown keys.
    pub fn decode(bytes: &[u8]) -> Result<Self, PassError> {
        let mut f = Fields::decode(bytes)?;
        if f.text(1)? != PASS_DOMAIN {
            return Err(PassError::Domain);
        }
        let issuer_key_id = f.fixed(2)?;
        let pass_id = f.fixed(3)?;
        let space_id = f.fixed(4)?;
        let node_id = f.fixed(5)?;
        let epoch = bounded(&mut f, 6)?;
        let person_ref = f.fixed(7)?;
        let device_key_hash = f.fixed(8)?;
        let purpose = f.text(9)?;
        let issued_at = bounded(&mut f, 10)?;
        let expires = bounded(&mut f, 11)?;
        let mode = Mode::parse(&f.text(12)?).ok_or(PassError::Malformed)?;
        let mut l = Fields::from_value(f.required(13)?)?;
        let limits = PassLimits {
            members: bounded(&mut l, 1)?,
            storage_bytes: bounded(&mut l, 2)?,
            history_days: bounded(&mut l, 3)?,
        };
        l.finish()?;
        let policy_version = bounded(&mut f, 14)?;
        let creation_op_id = optional_fixed(&mut f, 15)?;
        let endpoint_ref = f.fixed(16)?;
        let boot_id = f.fixed(17)?;
        let invite_id = optional_fixed(&mut f, 18)?;
        let bot_key_hash = optional_fixed(&mut f, 19)?;
        f.finish()?;
        if epoch == 0 || policy_version == 0 || purpose.is_empty() || purpose.len() > PURPOSE_MAX {
            return Err(PassError::Malformed);
        }
        Ok(Self {
            issuer_key_id,
            pass_id,
            space_id,
            node_id,
            epoch,
            person_ref,
            device_key_hash,
            purpose,
            issued_at,
            expires,
            mode,
            limits,
            policy_version,
            creation_op_id,
            endpoint_ref,
            boot_id,
            invite_id,
            bot_key_hash,
        })
    }

    /// Decode an envelope, check the domain and the signature under the
    /// pinned key named by key 2. Nothing about the target is checked here.
    pub fn open(envelope: &[u8], keys: &IssuerKeys) -> Result<Self, PassError> {
        if envelope.len() > ENVELOPE_MAX {
            return Err(PassError::Malformed);
        }
        let env = SignedEnvelope::decode(envelope).map_err(|_| PassError::Malformed)?;
        let pass = Self::decode(&env.record)?;
        let key = keys
            .find(&pass.issuer_key_id)
            .ok_or(PassError::UnknownIssuer)?;
        env.verify(key).map_err(|_| PassError::Signature)?;
        Ok(pass)
    }

    /// Check the target, operation and time. Call after [`Self::open`].
    pub fn check(&self, e: &Expect) -> Result<(), PassError> {
        if &self.node_id != e.node_id {
            return Err(PassError::Node);
        }
        if &self.boot_id != e.boot_id {
            return Err(PassError::Boot);
        }
        if self.epoch != e.epoch {
            return Err(PassError::Epoch);
        }
        if self.purpose != e.purpose {
            return Err(PassError::Purpose);
        }
        // Each purpose-bound field is present exactly for its purpose.
        if (self.purpose == "initialize") != self.creation_op_id.is_some()
            || (self.purpose == "join") != self.invite_id.is_some()
            || (self.purpose == "bot") != self.bot_key_hash.is_some()
        {
            return Err(PassError::Operation);
        }
        if &self.device_key_hash != e.device_key_hash {
            return Err(PassError::Device);
        }
        if self.expires <= self.issued_at || self.expires - self.issued_at > MAX_LIFETIME_MS {
            return Err(PassError::Lifetime);
        }
        if self.issued_at > e.now.saturating_add(MAX_SKEW_MS) {
            return Err(PassError::NotYetValid);
        }
        if e.now >= self.expires {
            return Err(PassError::Expired);
        }
        Ok(())
    }

    /// [`Self::open`] then [`Self::check`].
    pub fn verify(envelope: &[u8], keys: &IssuerKeys, e: &Expect) -> Result<Self, PassError> {
        let pass = Self::open(envelope, keys)?;
        pass.check(e)?;
        Ok(pass)
    }
}
