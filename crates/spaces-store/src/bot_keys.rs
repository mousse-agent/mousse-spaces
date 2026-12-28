//! Bot key bindings (`bot.bind`, `bot.keys`): a runner device's signed
//! binding of its bot's ID and public key, kept for readers who check
//! request chains in local mode. The store keeps a binding only from the
//! bot's current runner, for an enabled bot of the caller's own, naming the
//! bot's registered key; and serves it only while that still holds. Readers
//! check the proof themselves (`spaces_core::wire::bot_keys::accept`).
use crate::{Connection, Id, Principal, Result, Session};
use rusqlite::{params, OptionalExtension, TransactionBehavior::*};
use spaces_core::wire::bot_keys::bound;
use spaces_core::{
    Error::{Denied, Limit},
    PublicKey,
};

/// Upper bound on a stored binding proof.
const MAX_PROOF_BYTES: usize = 4096;

/// A bound bot as the store serves it: its owner, its registered key, its
/// current runner's key and the runner's signed binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundBot {
    pub bot: Id,
    pub owner: Id,
    pub key: PublicKey,
    pub runner: PublicKey,
    pub proof: Vec<u8>,
}

fn table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS bot_key_proofs (
            bot BLOB PRIMARY KEY CHECK(length(bot)=16),
            runner BLOB NOT NULL CHECK(length(runner)=16),
            proof BLOB NOT NULL
         ) STRICT;",
    )?;
    Ok(())
}

impl Session<'_> {
    /// Keep `proof` as `bot`'s binding: signed by the caller's device for
    /// this Group, naming the caller, `bot` and its registered key; the bot
    /// enabled and run by this device. Replaces an earlier binding.
    pub fn bot_bind(&self, bot: Id, proof: &[u8]) -> Result<()> {
        if proof.len() > MAX_PROOF_BYTES {
            return Err(Limit.into());
        }
        let (owner, named, key) = bound(proof, self.group, self.key).map_err(|_| Denied)?;
        self.transaction(Immediate, |db, actor| {
            let Principal::Person { id, device, .. } = actor else {
                return Err(Denied.into());
            };
            if owner != id || named != bot {
                return Err(Denied.into());
            }
            let registered: Option<Vec<u8>> = db
                .query_row(
                    "SELECT pub FROM active_bots WHERE id=? AND owner=? AND runner=?",
                    params![bot, id, device],
                    |r| r.get(0),
                )
                .optional()?;
            if registered.as_deref() != Some(key.as_bytes().as_slice()) {
                return Err(Denied.into());
            }
            table(db)?;
            db.execute(
                "INSERT INTO bot_key_proofs VALUES(?1,?2,?3)
                 ON CONFLICT(bot) DO UPDATE SET runner=excluded.runner, proof=excluded.proof",
                params![bot, device, proof],
            )?;
            Ok(())
        })
    }

    /// The current bindings of `bots` that the caller sees in `channel`,
    /// sorted by bot. A bot without one, or whose runner changed or was
    /// revoked since it bound, or that is disabled, removed or not in the
    /// channel, is left out.
    pub fn bot_keys(&self, channel: Id, bots: &[Id]) -> Result<Vec<BoundBot>> {
        self.transaction(Deferred, |db, actor| {
            let place = actor.channel(db, channel)?;
            let (_, seen) = crate::view::selection(db, &actor, &place)?;
            let mut out = Vec::new();
            if !crate::bots::has_table(db, "bot_key_proofs")? {
                return Ok(out);
            }
            let mut q = db.prepare(
                "SELECT b.owner,b.pub,d.pub,p.proof FROM active_bots b
                 JOIN bot_key_proofs p ON p.bot=b.id AND p.runner=b.runner
                 JOIN devices d ON d.id=b.runner AND d.member_id=b.owner
                 WHERE b.id=?",
            )?;
            let mut asked = bots.to_vec();
            asked.sort_unstable();
            asked.dedup();
            for bot in asked {
                if seen.binary_search(&bot).is_err() {
                    continue;
                }
                let row = q
                    .query_row([bot], |r| {
                        Ok((
                            r.get::<_, Id>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, Vec<u8>>(3)?,
                        ))
                    })
                    .optional()?;
                let Some((owner, key, runner, proof)) = row else {
                    continue;
                };
                out.push(BoundBot {
                    bot,
                    owner,
                    key: PublicKey::from_sec1(&key).map_err(|_| crate::Error::Invalid)?,
                    runner: PublicKey::from_sec1(&runner).map_err(|_| crate::Error::Invalid)?,
                    proof,
                });
            }
            Ok(out)
        })
    }
}
