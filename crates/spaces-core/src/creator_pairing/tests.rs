use super::{
    server::{Channel, Server},
    *,
};
use crate::locator::Trust;
use rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;

const NOW: u64 = 1_700_000_000_000;
const CHANNEL: Channel = Channel([1; 16]);
const OTHER: Channel = Channel([2; 16]);
const CLAIM: Id = [0xaa; 16];

// Predictable draws only for these synthetic protocol examples. Never exported.
struct Draw(u8);
impl TryRng for Draw {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Infallible> {
        for byte in dst {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}
impl TryCryptoRng for Draw {}

fn synthetic(n: u8) -> SoftwareKey {
    let mut scalar = [0; 32];
    scalar[31] = n;
    SoftwareKey::from_secret_bytes(&scalar).unwrap()
}

fn binding(signing: &SoftwareKey) -> Binding {
    let server = signing.public_key();
    let connection = Connection {
        origin: "https://team.example:8443".parse().unwrap(),
        fingerprint: server.fingerprint(),
        trust: Trust::Ca,
    };
    Binding::checked(
        &Locator::Setup(connection.clone()),
        &connection,
        server,
        Context::Remote,
        NOW,
    )
    .unwrap()
}

fn issue(signing: &SoftwareKey) -> (Server<'_>, DirectCode) {
    Server::issue(binding(signing), signing, NOW, &mut Draw(0)).unwrap()
}

mod rejection;
mod vector;

fn start<'a>(
    server: &mut Server<'_>,
    signing: &SoftwareKey,
    device: &'a SoftwareKey,
    code: DirectCode,
) -> (Waiting<'a>, Begin) {
    let client = Client::new(binding(signing), device, CLAIM, &mut Draw(32)).unwrap();
    let hello = server
        .challenge(CHANNEL, client.nonce, NOW, &mut Draw(64))
        .unwrap();
    client.start(hello, code, NOW, &mut Draw(96)).unwrap()
}

#[test]
fn one_channel_and_one_success_per_code() {
    let signing = synthetic(1);
    let device = synthetic(2);
    let (mut server, code) = issue(&signing);
    let (waiting, begin) = start(&mut server, &signing, &device, code);
    assert!(server.challenge(OTHER, [4; 32], NOW, &mut Draw(3)).is_err());
    assert!(server
        .respond(OTHER, Begin(begin.0.clone()), NOW, &mut Draw(4))
        .is_err());
    let reply = server.respond(CHANNEL, begin, NOW, &mut Draw(128)).unwrap();
    let finish = waiting.finish(reply, NOW + 59_999).unwrap();
    let replay = || Finish(finish.0.clone());
    assert!(server.finish(OTHER, replay(), NOW + 59_999).is_err());
    let verified = server.finish(CHANNEL, replay(), NOW + 59_999).unwrap();
    assert_eq!(verified.device, device.public_key());
    assert_eq!(verified.claim, CLAIM);
    assert!(server.finish(CHANNEL, finish, NOW + 59_999).is_err());
    assert!(server
        .challenge(OTHER, [5; 32], NOW + 60_000, &mut Draw(8))
        .is_err());
}

#[test]
fn attempts_deadlines_and_clock_rollback_fail_closed() {
    let signing = synthetic(1);
    let device = synthetic(2);
    let (mut server, _) = issue(&signing);
    for attempt in 1..=5 {
        server
            .challenge(CHANNEL, [9; 32], NOW, &mut Draw(attempt))
            .unwrap();
        server.cancel(CHANNEL, NOW).unwrap();
    }
    assert!(server
        .challenge(CHANNEL, [9; 32], NOW, &mut Draw(6))
        .is_err());

    let (mut server, code) = issue(&signing);
    let (waiting, begin) = start(&mut server, &signing, &device, code);
    let reply = server.respond(CHANNEL, begin, NOW, &mut Draw(128)).unwrap();
    assert!(waiting.finish(reply, NOW + 60_000).is_err());
    server.tick(NOW + 60_000).unwrap();
    let hello = server
        .challenge(OTHER, [7; 32], NOW + 599_999, &mut Draw(65))
        .unwrap();
    let challenge =
        Challenge::verify(&hello.0, signing.public_key(), [7; 32], NOW + 599_999).unwrap();
    assert_eq!(challenge.expires, NOW + 600_000);
    assert!(server.tick(NOW + 600_000).is_err());
    assert!(server
        .challenge(CHANNEL, [7; 32], NOW, &mut Draw(66))
        .is_err());

    let (mut server, _) = issue(&signing);
    assert!(server.tick(NOW - 1).is_err());
    assert!(server
        .challenge(CHANNEL, [7; 32], NOW, &mut Draw(64))
        .is_err());
}
