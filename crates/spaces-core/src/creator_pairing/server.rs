use super::*;
use crate::wire::{public, MAX};

const MAX_ATTEMPTS: usize = 5;

/// Local correlation handle supplied by the owner of the exchange. Never a wire field.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Channel(pub Id);

/// Evidence of confirmation only. No grant, membership or permissions.
pub struct Verified {
    pub device: PublicKey,
    pub claim: Id,
}

struct Pending {
    device: PublicKey,
    responder: cpace::Responder,
    transcript: Transcript,
}

enum Step {
    Begin {
        challenge: Challenge,
        code: DirectCode,
    },
    Finish(Box<Pending>),
}

struct Attempt {
    channel: Channel,
    deadline: u64,
    step: Step,
}

/// One volatile slot. No registry or cross-connection lookup service.
pub struct Server {
    binding: Binding,
    signing: SoftwareKey,
    code: Option<DirectCode>,
    issued_nonces: Vec<Hash>,
    expires: u64,
    last: u64,
    active: Option<Attempt>,
}
redact!(Channel, Verified, Server);

impl Server {
    pub fn issue(
        binding: Binding,
        signing: &SoftwareKey,
        now: u64,
        rng: &mut impl CryptoRng,
    ) -> Result<(Self, DirectCode)> {
        require(now <= MAX - 600_000 && binding.server == signing.public_key())?;
        // The only slot is empty at issuance.
        let code = DirectCode::generate_avoiding(rng, |_| false);
        Ok((
            Self {
                binding,
                signing: signing.clone(),
                code: Some(code.clone()),
                issued_nonces: Vec::with_capacity(MAX_ATTEMPTS),
                expires: now + 600_000,
                last: now,
                active: None,
            },
            code,
        ))
    }

    /// The offline caller drives expiry. A backwards clock invalidates the slot.
    pub fn tick(&mut self, now: u64) -> Result<()> {
        if now < self.last || now >= self.expires {
            self.code = None;
            self.active = None;
            return Err(Failed);
        }
        self.last = now;
        if self.active.as_ref().is_some_and(|a| now >= a.deadline) {
            self.active = None;
        }
        Ok(())
    }

    pub fn challenge(
        &mut self,
        channel: Channel,
        client: Hash,
        now: u64,
        rng: &mut impl CryptoRng,
    ) -> Result<Hello> {
        self.tick(now)?;
        require(
            self.active.is_none() && self.issued_nonces.len() < MAX_ATTEMPTS && self.code.is_some(),
        )?;
        require(channel.0 != [0; 16] && client != [0; 32])?;
        let mut nonce = [0; 32];
        rng.fill_bytes(&mut nonce);
        require(nonce != [0; 32] && nonce != client && !self.issued_nonces.contains(&nonce))?;
        // Charge before signing. The slot retains the history across cancellation
        // and expiry, but only the pending step keeps the code on the last try.
        self.issued_nonces.push(nonce);
        let code = if self.issued_nonces.len() == MAX_ATTEMPTS {
            self.code.take()
        } else {
            self.code.clone()
        }
        .ok_or(Failed)?;
        let deadline = self.expires.min(now + 60_000);
        let challenge = Challenge {
            client,
            nonce,
            expires: deadline,
        };
        let hello = Hello(challenge.signed(&self.signing));
        self.active = Some(Attempt {
            channel,
            deadline,
            step: Step::Begin { challenge, code },
        });
        Ok(hello)
    }

    // Only the bound channel can consume a step. Consume before parsing so
    // malformed records, wrong order and failed proofs never permit retries.
    fn take(&mut self, channel: Channel, now: u64) -> Result<Attempt> {
        self.tick(now)?;
        require(self.active.as_ref().is_some_and(|a| a.channel == channel))?;
        self.active.take().ok_or(Failed)
    }

    /// The selected server binding this slot was issued for.
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// Whether the code can still be used.
    pub fn live(&self) -> bool {
        self.code.is_some()
    }

    pub fn cancel(&mut self, channel: Channel, now: u64) -> Result<()> {
        self.take(channel, now).map(drop)
    }

    pub fn respond(
        &mut self,
        channel: Channel,
        begin: Begin,
        now: u64,
        rng: &mut impl CryptoRng,
    ) -> Result<Reply> {
        let Attempt { deadline, step, .. } = self.take(channel, now)?;
        let Step::Begin { challenge, code } = step else {
            return Err(Failed);
        };
        let mut f = fields(&begin.0)?;
        let lookup = DirectLookup::from_canonical(&f.text(1)?).ok_or(Failed)?;
        require(lookup == code.lookup() && f.text(2)? == PURPOSE)?;
        let device = public(&mut f, 3)?;
        let a = f.fixed::<SHARE>(4)?;
        f.finish()?;
        let ci = self.binding.ci(&lookup, &challenge.client, device)?;
        let (responder, b) =
            cpace::Responder::respond(&inputs(&code.secret(), &ci, &challenge.nonce), &a, rng)
                .map_err(|_| Failed)?;
        let reply = Reply(pack(vec![(1, bytes(&b))]));
        let transcript = Transcript {
            ci,
            nonce: challenge.nonce,
            a: a.to_vec(),
            b,
        };
        self.active = Some(Attempt {
            channel,
            deadline,
            step: Step::Finish(Box::new(Pending {
                device,
                responder,
                transcript,
            })),
        });
        Ok(reply)
    }

    pub fn finish(&mut self, channel: Channel, finish: Finish, now: u64) -> Result<Verified> {
        let Step::Finish(pending) = self.take(channel, now)?.step else {
            return Err(Failed);
        };
        let Pending {
            device,
            responder,
            transcript,
        } = *pending;
        let mut f = fields(&finish.0)?;
        let c = f.fixed::<{ cpace::TAG_LEN }>(1)?;
        let proof = f.bytes(2)?;
        let claim = f.fixed::<16>(3)?;
        f.finish()?;
        require(claim != [0; 16])?;
        let confirmed = responder.finish(&c).map_err(|_| Failed)?;
        require(confirmed.peer_ad().is_empty())?;
        drop(confirmed);
        let envelope = SignedEnvelope::decode(&proof).map_err(|_| Failed)?;
        require(envelope.record == transcript.record(&c, &claim))?;
        envelope.verify(&device).map_err(|_| Failed)?;
        self.code = None;
        Ok(Verified { device, claim })
    }
}
