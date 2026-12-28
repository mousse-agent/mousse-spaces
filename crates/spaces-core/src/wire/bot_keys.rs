//! Another member's bot public key, for checking signed request chains in a
//! Group whose verified genesis names no keepers (local mode). Servers that
//! echo [`super::FEATURE_PRIVATE`] carry it, since checking it needs
//! `private.devices`.
//!
//! The bot's runner device (one of its owner's devices, holding the bot's
//! private key) signs a binding of the Group, the owner, the assigned bot
//! ID, the bot's exact public key and itself, once it knows the ID
//! (`bot.bind`). A reader (`bot.keys`) keeps a key only when that binding
//! checks and its signer is one of the owner's devices that
//! `private.devices` vouches for now, and the directory lists the bot as
//! active under that owner ([`accept`]). Neither the server's bot table
//! nor a moderator can make a key count by itself.
//!
//! Requests have `encode` (client) and `decode(body)` (server); replies have
//! `encode` (server) and `decode(Fields)` (client). Every one refuses unknown
//! fields.
use super::private::MAX_PEOPLE;
use super::{
    ensure, key, pack, public, read_ids, sorted_ids, text, Fields, Invalid, Purpose, Result,
    SpaceSigner, Value,
};
use crate::{Id, PublicKey};
use Value::*;

/// Domain of the record that binds a bot's key to its owner and runner.
pub const BIND_DOMAIN: &str = "mousse.spaces.bots.key.v0";

fn id(i: &Id) -> Value {
    Bytes(i.to_vec())
}

/// The canonical record a runner device signs: 1 domain, 2 group, 3 owner,
/// 4 bot, 5 bot key, 6 runner (the signing device's key).
pub fn binding(group: Id, owner: Id, bot: Id, bot_key: PublicKey, runner: PublicKey) -> Vec<u8> {
    pack(vec![
        (1, text(BIND_DOMAIN)),
        (2, id(&group)),
        (3, id(&owner)),
        (4, id(&bot)),
        (5, key(bot_key)),
        (6, key(runner)),
    ])
}

/// The binding proof: the runner device's signed envelope over [`binding`].
pub fn sign_binding(
    signer: &(impl SpaceSigner + ?Sized),
    group: Id,
    owner: Id,
    bot: Id,
    bot_key: PublicKey,
) -> Result<Vec<u8>> {
    let runner = signer.public_key();
    let record = binding(group, owner, bot, bot_key, runner);
    super::signer::envelope(signer, runner, group, Purpose::Command, record)
}

/// Check `proof` is `runner`'s signature over a binding in `group`, and
/// return the owner, bot and bot key it names. The caller checks them.
pub fn bound(proof: &[u8], group: Id, runner: PublicKey) -> Result<(Id, Id, PublicKey)> {
    let record = super::checked(proof, runner)?;
    let mut f = Fields::decode(&record)?;
    ensure(f.text(1)? == BIND_DOMAIN)?;
    let owner: Id = f.fixed(3)?;
    let bot: Id = f.fixed(4)?;
    let bot_key = public(&mut f, 5)?;
    ensure(record == binding(group, owner, bot, bot_key, runner))?;
    Ok((owner, bot, bot_key))
}

/// `bot.bind`: 1 bot, 2 proof (from [`sign_binding`], by the caller's
/// device, which must be the bot's runner).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub bot: Id,
    pub proof: Vec<u8>,
}

impl Bind {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.bot)), (2, Bytes(self.proof.clone()))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            bot: f.fixed(1)?,
            proof: f.bytes(2)?,
        };
        ensure(!s.proof.is_empty())?;
        f.finish()?;
        Ok(s)
    }
}

/// `bot.keys`: 1 place (a channel the caller reads), 2 bots (sorted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    pub place: Id,
    pub bots: Vec<Id>,
}

impl Lookup {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, id(&self.place)), (2, sorted_ids(&self.bots))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let s = Self {
            place: f.fixed(1)?,
            bots: read_ids(&mut f, 2, MAX_PEOPLE)?,
        };
        ensure(!s.bots.is_empty())?;
        f.finish()?;
        Ok(s)
    }
}

/// One bound bot: 1 bot, 2 owner, 3 key, 4 runner, 5 proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotKey {
    pub bot: Id,
    pub owner: Id,
    pub key: PublicKey,
    pub runner: PublicKey,
    pub proof: Vec<u8>,
}

impl BotKey {
    /// Whether `runner` signed exactly this binding in `group`. Who the
    /// runner is is checked by [`accept`].
    pub fn verify(&self, group: Id) -> Result<()> {
        ensure(bound(&self.proof, group, self.runner)? == (self.owner, self.bot, self.key))
    }
}

/// The `bot.keys` reply: 1 bots, ordered by bot, one entry each. A bot
/// asked about with no current binding is left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotKeys {
    pub bots: Vec<BotKey>,
}

impl BotKeys {
    pub fn encode(&self) -> Vec<u8> {
        let mut bots: Vec<&BotKey> = self.bots.iter().collect();
        bots.sort_unstable_by_key(|b| b.bot);
        bots.dedup_by_key(|b| b.bot);
        let items = bots
            .iter()
            .map(|b| {
                Map(vec![
                    (1, id(&b.bot)),
                    (2, id(&b.owner)),
                    (3, key(b.key)),
                    (4, key(b.runner)),
                    (5, Bytes(b.proof.clone())),
                ])
            })
            .collect();
        pack(vec![(1, Array(items))])
    }

    pub fn decode(fields: Fields) -> Result<Self> {
        let mut f = fields;
        let listed = f.array(1)?;
        ensure(listed.len() <= MAX_PEOPLE)?;
        let mut bots: Vec<BotKey> = Vec::with_capacity(listed.len());
        for v in listed {
            let mut d = Fields::from_value(v).map_err(|_| Invalid)?;
            let b = BotKey {
                bot: d.fixed(1)?,
                owner: d.fixed(2)?,
                key: public(&mut d, 3)?,
                runner: public(&mut d, 4)?,
                proof: d.bytes(5)?,
            };
            d.finish()?;
            ensure(bots.last().is_none_or(|last| last.bot < b.bot))?;
            bots.push(b);
        }
        f.finish()?;
        Ok(Self { bots })
    }
}

/// The bot keys a reader may use: each entry asked about whose binding
/// verifies for `group`, whose bot `live` lists (active bots, each with its
/// owner, from the directory) under the same owner, and whose runner is one
/// of that owner's `devices` (current devices, each vouched for by its own
/// binding proof, from `private.devices`). Anything else is left out, so a
/// chain it signed does not verify.
pub fn accept(
    group: Id,
    asked: &[Id],
    entries: &[BotKey],
    live: &[(Id, Id)],
    devices: &[(Id, PublicKey)],
) -> Vec<(Id, PublicKey)> {
    let mut out: Vec<(Id, PublicKey)> = Vec::new();
    for e in entries {
        let ok = asked.contains(&e.bot)
            && !out.iter().any(|(b, _)| *b == e.bot)
            && live.contains(&(e.bot, e.owner))
            && devices.contains(&(e.owner, e.runner))
            && e.verify(group).is_ok();
        if ok {
            out.push((e.bot, e.key));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    const G: Id = [1; 16];
    const OWNER: Id = [2; 16];
    const BOT: Id = [3; 16];

    fn fields(body: &[u8]) -> Fields {
        Fields::decode(body).unwrap()
    }

    struct World {
        runner: SoftwareKey,
        bot: SoftwareKey,
        entry: BotKey,
    }

    fn k(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn world() -> World {
        let runner = k(1);
        let bot = k(2);
        let proof = sign_binding(&runner, G, OWNER, BOT, bot.public_key()).unwrap();
        let entry = BotKey {
            bot: BOT,
            owner: OWNER,
            key: bot.public_key(),
            runner: runner.public_key(),
            proof,
        };
        World { runner, bot, entry }
    }

    fn accepted(w: &World, entry: &BotKey) -> Vec<(Id, PublicKey)> {
        accept(
            G,
            &[BOT],
            std::slice::from_ref(entry),
            &[(BOT, OWNER)],
            &[(OWNER, w.runner.public_key())],
        )
    }

    #[test]
    fn frames_round_trip() {
        let w = world();
        let bind = Bind {
            bot: BOT,
            proof: w.entry.proof.clone(),
        };
        assert_eq!(Bind::decode(&bind.encode()).unwrap(), bind);
        let lookup = Lookup {
            place: G,
            bots: vec![BOT, [9; 16]],
        };
        assert_eq!(Lookup::decode(&lookup.encode()).unwrap(), lookup);
        let keys = BotKeys {
            bots: vec![w.entry.clone()],
        };
        assert_eq!(BotKeys::decode(fields(&keys.encode())).unwrap(), keys);
        let none = Lookup {
            place: G,
            bots: vec![],
        };
        assert!(Lookup::decode(&none.encode()).is_err());
    }

    #[test]
    fn a_runner_signed_binding_is_accepted() {
        let w = world();
        assert_eq!(accepted(&w, &w.entry), vec![(BOT, w.bot.public_key())]);
    }

    #[test]
    fn a_binding_for_another_group_bot_or_key_is_refused() {
        let w = world();
        assert!(accept(
            [7; 16],
            &[BOT],
            std::slice::from_ref(&w.entry),
            &[(BOT, OWNER)],
            &[(OWNER, w.runner.public_key())]
        )
        .is_empty());
        // Rebound onto another bot ID: the record names the old one.
        let other: Id = [4; 16];
        let mut rebound = w.entry.clone();
        rebound.bot = other;
        assert!(accept(
            G,
            &[other],
            &[rebound],
            &[(other, OWNER)],
            &[(OWNER, w.runner.public_key())]
        )
        .is_empty());
        // A swapped key (the server's word) does not match the signed one.
        let mut swapped = w.entry.clone();
        swapped.key = k(3).public_key();
        assert!(accepted(&w, &swapped).is_empty());
        // A bot not asked about is ignored.
        assert!(accept(
            G,
            &[[5; 16]],
            std::slice::from_ref(&w.entry),
            &[(BOT, OWNER)],
            &[(OWNER, w.runner.public_key())]
        )
        .is_empty());
    }

    #[test]
    fn a_wrong_signer_or_owner_is_refused() {
        let w = world();
        // Signed by a device that is not the owner's (a moderator's).
        let moderator = k(4);
        let by_moderator = BotKey {
            runner: moderator.public_key(),
            proof: sign_binding(&moderator, G, OWNER, BOT, w.bot.public_key()).unwrap(),
            ..w.entry.clone()
        };
        assert!(accepted(&w, &by_moderator).is_empty());
        // The moderator's device vouched for as theirs, not the owner's.
        const MOD: Id = [6; 16];
        assert!(accept(
            G,
            &[BOT],
            &[by_moderator],
            &[(BOT, OWNER)],
            &[(MOD, moderator.public_key())]
        )
        .is_empty());
        // The server claims another owner.
        let mut reowned = w.entry.clone();
        reowned.owner = MOD;
        assert!(accept(
            G,
            &[BOT],
            &[reowned],
            &[(BOT, MOD)],
            &[(MOD, w.runner.public_key())]
        )
        .is_empty());
        // A runner key the proof was not signed by.
        let mut relabeled = w.entry.clone();
        relabeled.runner = moderator.public_key();
        assert!(accept(
            G,
            &[BOT],
            &[relabeled],
            &[(BOT, OWNER)],
            &[
                (OWNER, moderator.public_key()),
                (OWNER, w.runner.public_key())
            ]
        )
        .is_empty());
    }

    #[test]
    fn a_removed_device_or_inactive_bot_is_refused() {
        let w = world();
        // The runner device is no longer among the owner's current devices.
        let other = k(5);
        assert!(accept(
            G,
            &[BOT],
            std::slice::from_ref(&w.entry),
            &[(BOT, OWNER)],
            &[(OWNER, other.public_key())]
        )
        .is_empty());
        // Pending, disabled or removed bots are not live in the directory.
        assert!(accept(
            G,
            &[BOT],
            std::slice::from_ref(&w.entry),
            &[],
            &[(OWNER, w.runner.public_key())]
        )
        .is_empty());
    }

    #[test]
    fn an_altered_proof_is_refused() {
        let w = world();
        let mut altered = w.entry.clone();
        let last = altered.proof.len() - 1;
        altered.proof[last] ^= 1;
        assert!(accepted(&w, &altered).is_empty());
        // Another valid envelope by the runner over a different record.
        let mut other = w.entry.clone();
        other.proof = sign_binding(&w.runner, G, OWNER, [8; 16], w.bot.public_key()).unwrap();
        assert!(accepted(&w, &other).is_empty());
    }
}
