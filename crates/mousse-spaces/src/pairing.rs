//! A volatile creator code for an unclaimed standalone server. The first
//! confirmed exchange makes its device key the single creator.
use spaces_core::{
    creator_pairing::{self as pairing, Begin, Binding, Channel, Finish, SystemRng},
    locator::{Connection, Context, Format, Locator, Origin, Trust},
    wire::{bytes, ensure, pack, Fields},
    Id, PublicKey,
};
use spaces_store::SoftwareKey;
use std::io;

/// Persist the confirmed creator key before it is used. An error fails the exchange.
pub type OnPaired = Box<dyn FnMut(PublicKey) -> io::Result<()> + Send>;

/// The operator delivers the code privately and separately from the link.
/// Neither is ever logged by this crate.
pub struct CreatorCode {
    /// Setup locator: origin, server key fingerprint and TLS pin.
    pub link: String,
    /// Twelve characters, single use, valid for ten minutes.
    pub code: zeroize::Zeroizing<String>,
}
impl std::fmt::Debug for CreatorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CreatorCode([redacted])")
    }
}

pub(crate) struct Pairing {
    slot: pairing::Server,
    on_paired: OnPaired,
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

impl Pairing {
    pub fn issue(
        signing: &SoftwareKey,
        origin: &str,
        spki: [u8; 32],
        loopback: bool,
        now: u64,
        on_paired: OnPaired,
    ) -> io::Result<(Self, CreatorCode)> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        let origin: Origin = origin.parse().map_err(|_| invalid())?;
        let connection = Connection {
            origin,
            fingerprint: signing.public_key().fingerprint(),
            trust: Trust::Pinned(spki),
        };
        let context = if loopback {
            Context::AllowLoopbackSetup
        } else {
            Context::Remote
        };
        let locator = Locator::Setup(connection.clone());
        let link = locator
            .encode(Format::AppUri, now, context)
            .map_err(|_| invalid())?;
        let binding = Binding::checked(&locator, &connection, signing.public_key(), context, now)
            .map_err(|_| invalid())?;
        let mut rng = SystemRng::new().map_err(|_| invalid())?;
        let (slot, code) =
            pairing::Server::issue(binding, signing, now, &mut rng).map_err(|_| invalid())?;
        Ok((
            Self { slot, on_paired },
            CreatorCode {
                link: link.as_str().to_owned(),
                code: zeroize::Zeroizing::new(code.as_str().to_owned()),
            },
        ))
    }

    pub fn hello(&mut self, channel: Id, body: &[u8], now: u64) -> Result<Vec<u8>> {
        let mut f = Fields::decode(body)?;
        let client = f.fixed(1)?;
        f.finish()?;
        let hello = self
            .slot
            .challenge(Channel(channel), client, now, &mut SystemRng::new()?)?;
        Ok(pack(vec![(1, bytes(&hello.into_bytes()))]))
    }

    pub fn begin(&mut self, channel: Id, body: &[u8], now: u64) -> Result<Vec<u8>> {
        let begin = Begin::from_bytes(single(body)?);
        let reply = self
            .slot
            .respond(Channel(channel), begin, now, &mut SystemRng::new()?)?;
        Ok(pack(vec![(1, bytes(&reply.into_bytes()))]))
    }

    /// Returns the creator key once it is persisted, and the client's claim.
    pub fn finish(&mut self, channel: Id, body: &[u8], now: u64) -> Result<(PublicKey, Id)> {
        let finish = Finish::from_bytes(single(body)?);
        let verified = self.slot.finish(Channel(channel), finish, now)?;
        (self.on_paired)(verified.device).map_err(|_| pairing::Failed)?;
        Ok((verified.device, verified.claim))
    }

    /// Retire the code if it expired or the clock went back.
    pub fn expire(&mut self, now: u64) {
        let _ = self.slot.tick(now);
    }

    /// A socket that leaves mid-exchange frees the slot for another attempt.
    pub fn abandon(&mut self, channel: Id, now: u64) {
        let _ = self.slot.cancel(Channel(channel), now);
    }

    pub fn live(&self) -> bool {
        self.slot.live()
    }
}

fn single(body: &[u8]) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    let value = f.bytes(1)?;
    f.finish()?;
    ensure(value.len() <= 512)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::pairing::DirectCode;
    use spaces_core::{
        creator_pairing::{Client, Hello},
        wire::{key, text},
    };

    const NOW: u64 = 1_700_000_000_000;
    const ORIGIN: &str = "https://127.0.0.1:8443";

    fn signing() -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[1; 32]).unwrap()
    }

    fn issued(server: &SoftwareKey) -> (Pairing, CreatorCode) {
        Pairing::issue(server, ORIGIN, [7; 32], true, NOW, Box::new(|_| Ok(()))).unwrap()
    }

    fn client<'a>(pairing: &Pairing, device: &'a SoftwareKey) -> Client<'a> {
        let binding = pairing.slot.binding().clone();
        Client::new(binding, device, [9; 16], &mut SystemRng::new().unwrap()).unwrap()
    }

    fn hello_body(client: &Client<'_>) -> Vec<u8> {
        pack(vec![(1, bytes(&client.nonce()))])
    }

    fn first(body: &[u8]) -> Vec<u8> {
        single(body).unwrap()
    }

    #[test]
    fn an_unused_code_can_be_replaced_once_it_expires() {
        let (mut pairing, _) = issued(&signing());
        pairing.expire(NOW + 599_999);
        assert!(pairing.live());
        pairing.expire(NOW + 600_000);
        assert!(!pairing.live());
    }

    #[test]
    fn an_expired_code_issues_no_challenge() {
        let server = signing();
        let device = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let (mut pairing, _) = issued(&server);
        let c = client(&pairing, &device);
        assert!(pairing
            .hello([1; 16], &hello_body(&c), NOW + 600_000)
            .is_err());
        // Expiry is permanent, even if the clock goes back.
        assert!(pairing.hello([1; 16], &hello_body(&c), NOW).is_err());
        assert!(!pairing.live());
    }

    #[test]
    fn a_begin_for_another_purpose_is_refused_and_spends_the_attempt() {
        let server = signing();
        let device = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
        let (mut pairing, code) = issued(&server);
        let c = client(&pairing, &device);
        let hello = first(&pairing.hello([1; 16], &hello_body(&c), NOW).unwrap());
        let code = DirectCode::parse(&code.code).unwrap();
        let (_, begin) = c
            .start(
                Hello::from_bytes(hello),
                code.clone(),
                NOW,
                &mut SystemRng::new().unwrap(),
            )
            .unwrap();
        let mut f = Fields::decode(&begin.into_bytes()).unwrap();
        let lookup = f.text(1).unwrap();
        assert_eq!(f.text(2).unwrap(), "creator");
        let device_key = PublicKey::from_sec1(&f.bytes(3).unwrap()).unwrap();
        let share = f.bytes(4).unwrap();
        let member = pack(vec![
            (1, text(&lookup)),
            (2, text("member")),
            (3, key(device_key)),
            (4, bytes(&share)),
        ]);
        let body = pack(vec![(1, bytes(&member))]);
        assert!(pairing.begin([1; 16], &body, NOW).is_err());
        // The step is consumed: the correct begin cannot follow on that attempt.
        let c = client(&pairing, &device);
        let hello = first(&pairing.hello([2; 16], &hello_body(&c), NOW).unwrap());
        let (_waiting, begin) = c
            .start(
                Hello::from_bytes(hello),
                code,
                NOW,
                &mut SystemRng::new().unwrap(),
            )
            .unwrap();
        // Another socket cannot take this attempt over.
        let body = pack(vec![(1, bytes(&begin.into_bytes()))]);
        assert!(pairing.begin([3; 16], &body, NOW).is_err());
    }
}
