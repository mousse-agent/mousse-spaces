//! Private conversation keys for Groups (stage 4, draft).
//!
//! A conversation key is sealed to every reader device with RFC 9180 HPKE
//! (base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305).
//! Nothing here talks to a server or stores anything.

mod hpke;

/// Why sealing, opening or checking failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The system random source failed.
    #[error("randomness unavailable")]
    Random,
    /// A key could not be derived or parsed.
    #[error("invalid key")]
    Key,
    /// Sealed bytes did not open: wrong key, wrong binding, or tampered.
    #[error("sealed data does not open")]
    Open,
}

pub type Result<T> = std::result::Result<T, Error>;
