//! Public destination descriptors. Parsing does not establish trust or make requests.
mod origin;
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
