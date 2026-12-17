//! Creator code exchange v1 (`spec/creator-pairing.md`). The listener owns
//! the transport, the volatile slot and persisting the confirmed creator key.
use crate::{
    locator::{Action, Connection, Context, Destination, Locator},
    wire::{bytes, key, pack, text, Challenge, Fields, Hash, Invalid},
    Id, PublicKey,
};
use mousse_net_core::{
    cpace::{self, Inputs},
    identity::SoftwareKey,
    pairing::{DirectCode, DirectLookup, DirectSecret},
    relay_hosted::records::SignedEnvelope,
};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};

const PURPOSE: &str = "creator";
const LIMIT: usize = 512;
const SHARE: usize = cpace::POINT_LEN + 2;
const RESPONSE: usize = SHARE + cpace::TAG_LEN;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("pairing_failed")]
pub struct Failed;
pub type Result<T> = std::result::Result<T, Failed>;

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Failed)
}

fn fields(raw: &[u8]) -> Result<Fields> {
    require(raw.len() <= LIMIT)?;
    Fields::decode(raw).map_err(|_| Failed)
}

impl From<mousse_net_core::cbor::FieldError> for Failed {
    fn from(_: mousse_net_core::cbor::FieldError) -> Self {
        Self
    }
}
impl From<Invalid> for Failed {
    fn from(_: Invalid) -> Self {
        Self
    }
}

macro_rules! redact {
    ($($ty:ty),+) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("[redacted]")
            }
        }
    )+};
}

macro_rules! message {
    ($($ty:ident),+) => {$(
        /// One exchange step as received or sent on the wire.
        pub struct $ty(Vec<u8>);
        impl $ty {
            pub fn from_bytes(raw: Vec<u8>) -> Self {
                Self(raw)
            }
            pub fn into_bytes(self) -> Vec<u8> {
                self.0
            }
        }
    )+};
}
message!(Hello, Begin, Reply, Finish);
redact!(Hello, Begin, Reply, Finish, Binding, Transcript);

mod rng;
mod server;
#[cfg(test)]
mod tests;
pub use rng::SystemRng;
pub use server::{Channel, Server, Verified};

/// The selected locator cannot supply its own independent trust decision.
#[derive(Clone)]
pub struct Binding {
    connection: Connection,
    server: PublicKey,
}

impl Binding {
    pub fn server(&self) -> PublicKey {
        self.server
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn checked(
        locator: &Locator,
        trusted: &Connection,
        server: PublicKey,
        context: Context,
        now: u64,
    ) -> Result<Self> {
        let preview = locator.preview(now, context).map_err(|_| Failed)?;
        let Destination::Standalone(connection) = preview.destination else {
            return Err(Failed);
        };
        require(
            preview.action == Action::Setup
                && &connection == trusted
                && connection.fingerprint == server.fingerprint(),
        )?;
        Ok(Self { connection, server })
    }

    fn ci(&self, lookup: &DirectLookup, client: &Hash, device: PublicKey) -> Result<Vec<u8>> {
        require(device != self.server && *client != [0; 32])?;
        Ok(pack(vec![
            (1, text("mousse-spaces-code-v1")),
            (2, text(&self.connection.origin.https())),
            (3, bytes(&self.connection.fingerprint)),
            (4, text(lookup.as_str())),
            (5, text(PURPOSE)),
            (6, bytes(client)),
            (7, key(device)),
        ]))
    }
}

fn inputs<'a>(secret: &'a DirectSecret, ci: &'a [u8], nonce: &'a Hash) -> Inputs<'a> {
    Inputs {
        prs: secret.as_bytes(),
        ci,
        sid: nonce,
        ad: &[],
    }
}

struct Transcript {
    ci: Vec<u8>,
    nonce: Hash,
    a: Vec<u8>,
    b: Vec<u8>,
}

/// A client owns a fresh nonce and borrows only the selected creator key.
pub struct Client<'a> {
    binding: Binding,
    device: &'a SoftwareKey,
    claim: Id,
    nonce: Hash,
}

pub struct Waiting<'a> {
    device: &'a SoftwareKey,
    claim: Id,
    started: u64,
    challenge: Challenge,
    ci: Vec<u8>,
    a: Vec<u8>,
    initiator: cpace::Initiator,
}
redact!(Client<'_>, Waiting<'_>);

impl<'a> Client<'a> {
    pub fn new(
        binding: Binding,
        device: &'a SoftwareKey,
        claim: Id,
        rng: &mut impl CryptoRng,
    ) -> Result<Self> {
        require(claim != [0; 16] && device.public_key() != binding.server)?;
        let mut nonce = [0; 32];
        rng.fill_bytes(&mut nonce);
        require(nonce != [0; 32])?;
        Ok(Self {
            binding,
            device,
            claim,
            nonce,
        })
    }

    /// The client nonce to send with the pairing hello.
    pub fn nonce(&self) -> Hash {
        self.nonce
    }

    pub fn start(
        self,
        hello: Hello,
        code: DirectCode,
        now: u64,
        rng: &mut impl CryptoRng,
    ) -> Result<(Waiting<'a>, Begin)> {
        require(hello.0.len() <= LIMIT)?;
        let challenge = Challenge::verify(&hello.0, self.binding.server, self.nonce, now)?;
        require(challenge.nonce != [0; 32] && challenge.nonce != self.nonce)?;
        let lookup = code.lookup();
        let device = self.device.public_key();
        let ci = self.binding.ci(&lookup, &self.nonce, device)?;
        let (initiator, a) =
            cpace::Initiator::start(&inputs(&code.secret(), &ci, &challenge.nonce), rng)
                .map_err(|_| Failed)?;
        let begin = Begin(pack(vec![
            (1, text(lookup.as_str())),
            (2, text(PURPOSE)),
            (3, key(device)),
            (4, bytes(&a)),
        ]));
        Ok((
            Waiting {
                device: self.device,
                claim: self.claim,
                started: now,
                challenge,
                ci,
                a,
                initiator,
            },
            begin,
        ))
    }
}

impl Waiting<'_> {
    // Consumes the initiator even on malformed replies or failed confirmation.
    pub fn finish(self, reply: Reply, now: u64) -> Result<Finish> {
        require(self.started <= now && now < self.challenge.expires)?;
        let mut f = fields(&reply.0)?;
        let b = f.fixed::<RESPONSE>(1)?;
        f.finish()?;
        let (confirmed, c) = self.initiator.finish(&b).map_err(|_| Failed)?;
        require(confirmed.peer_ad().is_empty())?;
        drop(confirmed);
        let transcript = Transcript {
            ci: self.ci,
            nonce: self.challenge.nonce,
            a: self.a,
            b: b.to_vec(),
        };
        let proof = SignedEnvelope::sign(transcript.record(&c, &self.claim), self.device);
        Ok(Finish(pack(vec![
            (1, bytes(&c)),
            (2, bytes(&proof.encode())),
            (3, bytes(&self.claim)),
        ])))
    }
}

impl Transcript {
    fn digest(&self, c: &[u8]) -> Hash {
        Sha256::digest(pack(vec![
            (1, bytes(&self.ci)),
            (2, bytes(&self.a)),
            (3, bytes(&self.b)),
            (4, bytes(c)),
        ]))
        .into()
    }

    fn record(&self, c: &[u8], claim: &Id) -> Vec<u8> {
        pack(vec![
            (1, text("mousse-spaces-pair-v1")),
            (2, bytes(&self.nonce)),
            (3, bytes(claim)),
            (4, bytes(&self.digest(c))),
        ])
    }
}
