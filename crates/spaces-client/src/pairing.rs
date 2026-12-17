//! Claim creator rights on an unclaimed standalone server with an
//! operator-issued setup link and code (`spec/creator-pairing.md`).
use crate::{now, transport::Transport, Address, Endpoint, Error, Result, Trust};
use mousse_net_core::{identity::SoftwareKey, pairing::DirectCode};
use spaces_core::{
    creator_pairing::{Binding, Client, Hello, Reply, SystemRng},
    locator::{self, Action, Connection, Context, Locator},
    wire::{bytes, pack, Login},
    Id,
};

/// Whether a server accepts a key as its creator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimState {
    Installed,
    NotInstalled,
}

/// A reviewed setup link, before any contact with the server.
#[derive(Debug, Clone, PartialEq)]
pub struct SetupCandidate {
    pub host: String,
    pub port: u16,
    /// Lowercase hex SHA-256 of the server signing key named by the link.
    pub fingerprint: String,
    /// The link names this endpoint's exact origin, server key and TLS pin.
    pub matches: bool,
}

impl Endpoint {
    /// Prove possession of `creator` and report whether the server installed
    /// it as creator. Use after a lost `claim_creator` reply.
    pub async fn claim_status(&self, creator: &SoftwareKey) -> Result<ClaimState> {
        match Transport::authenticate(self, creator, None, Login::Creator).await {
            Ok((_, mut f)) => match f.text(7)?.as_str() {
                "creator" => Ok(ClaimState::Installed),
                _ => Err(Error::Invalid),
            },
            Err(Error::Denied) => Ok(ClaimState::NotInstalled),
            Err(other) => Err(other),
        }
    }

    fn context(&self) -> Context {
        if self.address.loopback().is_some() {
            Context::AllowLoopbackSetup
        } else {
            Context::Remote
        }
    }

    /// The setup descriptor this trusted endpoint would accept.
    fn connection(&self) -> Result<Connection> {
        let host = match &self.address {
            Address::Socket(a) if a.is_ipv6() => format!("[{}]", a.ip()),
            Address::Socket(a) => a.ip().to_string(),
            Address::Name { host, .. } => host.clone(),
        };
        let port = match &self.address {
            Address::Socket(a) => a.port(),
            Address::Name { port, .. } => *port,
        };
        let origin = format!("https://{host}:{port}")
            .parse()
            .map_err(|_| Error::Trust)?;
        let trust = match &self.trust {
            Trust::Pinned { spki, .. }
            | Trust::WebPki {
                spki: Some(spki), ..
            } => locator::Trust::Pinned(*spki),
            Trust::WebPki { spki: None, .. } => locator::Trust::Ca,
        };
        Ok(Connection {
            origin,
            fingerprint: self.server.fingerprint(),
            trust,
        })
    }

    fn setup(&self, link: &str, time: u64) -> Result<(Locator, Connection)> {
        let locator = Locator::parse(link, time, self.context()).map_err(|_| Error::Invalid)?;
        let preview = locator
            .preview(time, self.context())
            .map_err(|_| Error::Invalid)?;
        let locator::Destination::Standalone(connection) = preview.destination else {
            return Err(Error::Invalid);
        };
        if preview.action != Action::Setup {
            return Err(Error::Invalid);
        }
        Ok((locator, connection))
    }

    /// Parse a setup link offline and compare it with this endpoint.
    pub fn review_setup_link(&self, link: &str) -> Result<SetupCandidate> {
        let (_, connection) = self.setup(link, now()?)?;
        Ok(SetupCandidate {
            host: connection.origin.host().to_owned(),
            port: connection.origin.port(),
            fingerprint: connection
                .fingerprint
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            matches: connection == self.connection()?,
        })
    }

    /// Run the creator code exchange. On success `creator` is the server's only
    /// creator key; use it with [`Endpoint::create`]. The code is single use.
    /// `save` must durably store the key and claim; it runs before the finish
    /// is sent, and an error stops the exchange. If the finish reply is lost,
    /// call [`Endpoint::claim_status`] with the saved key.
    pub async fn claim_creator(
        &self,
        link: &str,
        code: &str,
        creator: &SoftwareKey,
        claim: Id,
        save: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let time = now()?;
        let (locator, _) = self.setup(link, time)?;
        let binding = Binding::checked(
            &locator,
            &self.connection()?,
            self.server,
            self.context(),
            time,
        )
        .map_err(|_| Error::Trust)?;
        let code = DirectCode::parse(code).map_err(|_| Error::Pairing)?;
        let mut rng = SystemRng::new().map_err(|_| Error::Pairing)?;
        let client = Client::new(binding, creator, claim, &mut rng).map_err(|_| Error::Pairing)?;
        let mut t = Transport::connect_only(self).await?;
        let mut f = t
            .exchange(
                "pair.hello",
                pack(vec![(1, bytes(&client.nonce()))]),
                "challenge",
            )
            .await?;
        let hello = Hello::from_bytes(f.bytes(1)?);
        f.finish()?;
        // The hello must carry this server's signature and the client nonce.
        let (waiting, begin) = client
            .start(hello, code, now()?, &mut rng)
            .map_err(|_| Error::Trust)?;
        let mut f = t
            .exchange(
                "pair.begin",
                pack(vec![(1, bytes(&begin.into_bytes()))]),
                "ok",
            )
            .await?;
        let reply = Reply::from_bytes(f.bytes(1)?);
        f.finish()?;
        let finish = waiting.finish(reply, now()?).map_err(|_| Error::Pairing)?;
        save()?;
        let mut f = t
            .exchange(
                "pair.finish",
                pack(vec![(1, bytes(&finish.into_bytes()))]),
                "ok",
            )
            .await?;
        if f.fixed::<16>(1)? != claim {
            return Err(Error::Invalid);
        }
        f.finish()?;
        Ok(())
    }
}
