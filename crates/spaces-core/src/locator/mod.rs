//! Public destination descriptors. Parsing does not establish trust or make requests.
mod codec;
mod origin;
use crate::{
    wire::{Hash, MAX},
    Id,
};
pub use origin::{AddressPolicy, Origin};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid_locator")]
    Invalid,
    #[error("unsupported_locator_version")]
    Version,
    #[error("expired_locator")]
    Expired,
    #[error("invalid_destination")]
    Destination,
}

pub type Result<T> = std::result::Result<T, Error>;

pub const MAX_INPUT: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    Remote,
    AllowLoopbackSetup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    AppUri,
    Paste,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Setup,
    Join,
    AddDevice,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Trust {
    Ca,
    Pinned(Hash),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Connection {
    pub origin: Origin,
    pub fingerprint: Hash,
    pub trust: Trust,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    Standalone(Connection),
    Managed,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Locator {
    Setup(Connection),
    Join {
        destination: Destination,
        group: Id,
        invite: Id,
        expires: u64,
    },
    /// Shown by a device of `member` to a new device of the same person,
    /// which asks to join that member with its own key. The member's
    /// approval of the comparison code decides; the link grants nothing.
    AddDevice {
        connection: Connection,
        group: Id,
        member: Id,
        expires: u64,
    },
}

/// Deliberately omits Group, invitation and member identifiers.
#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
    pub action: Action,
    pub destination: Destination,
}

/// Access the actual link only for an explicit export.
pub struct Encoded(String);

impl Encoded {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

macro_rules! redact {
    ($($ty:ident),+) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([redacted])"))
            }
        }
    )+};
}
redact!(Locator, Connection, Trust, Encoded);

impl Locator {
    pub fn action(&self) -> Action {
        match self {
            Self::Setup(_) => Action::Setup,
            Self::Join { .. } => Action::Join,
            Self::AddDevice { .. } => Action::AddDevice,
        }
    }

    pub fn preview(&self, now: u64, context: Context) -> Result<Preview> {
        self.validate(now, context)?;
        let destination = match self {
            Self::Setup(c) | Self::AddDevice { connection: c, .. } => {
                Destination::Standalone(c.clone())
            }
            Self::Join { destination, .. } => destination.clone(),
        };
        Ok(Preview {
            action: self.action(),
            destination,
        })
    }

    fn validate(&self, now: u64, context: Context) -> Result<()> {
        if now > MAX {
            return Err(Error::Invalid);
        }
        let connection = match self {
            Self::Setup(c) => c,
            Self::Join {
                destination,
                group,
                invite,
                expires,
            } => {
                validate_request(group, invite, *expires, now, 86_400_000)?;
                match destination {
                    Destination::Standalone(c) => c,
                    Destination::Managed => return Ok(()),
                }
            }
            Self::AddDevice {
                connection,
                group,
                member,
                expires,
            } => {
                validate_request(group, member, *expires, now, 300_000)?;
                connection
            }
        };
        if connection.origin.policy() == AddressPolicy::SameMachine
            && !(context == Context::AllowLoopbackSetup && self.action() == Action::Setup)
        {
            return Err(Error::Destination);
        }
        if connection.fingerprint == [0; 32] || connection.trust == Trust::Pinned([0; 32]) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

fn validate_request(group: &Id, id: &Id, expires: u64, now: u64, window: u64) -> Result<()> {
    if *group == [0; 16] || *id == [0; 16] || expires > MAX || expires > now + window {
        return Err(Error::Invalid);
    }
    if expires <= now {
        return Err(Error::Expired);
    }
    Ok(())
}
