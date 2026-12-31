//! Bot limits (`bot-limits-v1`): which bots a bot's reply may start. Served
//! by servers that echo [`FEATURE_BOT_LIMITS`](super::FEATURE_BOT_LIMITS);
//! clients never declare it.
//!
//! A limit is `[bot id, [bot id, ...]]`: the calling bot, then the bots it
//! may start, sorted, without repeats and without the bot itself. A list of
//! limits is sorted by bot without repeats.
//!
//! - `bot.limits.set`, a signed command ([`super::Action::SetBotLimits`]):
//!   `{1: expected limits version, 2: [limit, ...]}`. The store refuses
//!   more than [`MAX_LIMITS`](crate::rights::MAX_LIMITS) limits (64 bots
//!   per set, not IDs) as `limit`, and a listed ID that was never a bot of
//!   the Group. One bot's list has no count of its own: the whole set is
//!   one signed command, which a server reads only within one control
//!   frame (16 KiB, about 900 IDs in total across the set). There is no
//!   cap per owner: a set replaces only the bots it names. Personal: it
//!   takes no Group revision and the reply is `{1: limits version}`.
//! - `bot.limits.read`: request `{}`, reply `{1: limits version, 2: [limit,
//!   ...]}` with the limits of the caller's own bots. Devices only. A
//!   reply past one frame (about 256 KiB) is `limit`.
use super::{bytes, count, ensure, pack, Fields, Invalid, Result, Value::*};
use crate::{rights::BotLimit, Id};

pub const READ: &str = "bot.limits.read";

fn id(value: &super::Value) -> Result<Id> {
    match value {
        Bytes(raw) => raw.as_slice().try_into().map_err(|_| Invalid),
        _ => Err(Invalid),
    }
}

/// Limits as a field value, sorted by bot.
pub(super) fn value(limits: &[BotLimit]) -> super::Value {
    let mut sorted: Vec<&BotLimit> = limits.iter().collect();
    sorted.sort_unstable_by_key(|l| l.bot);
    Array(
        sorted
            .into_iter()
            .map(|l| {
                let mut may_ask = l.may_ask.clone();
                may_ask.sort_unstable();
                Array(vec![
                    bytes(&l.bot),
                    Array(may_ask.iter().map(|b| bytes(b)).collect()),
                ])
            })
            .collect(),
    )
}

/// Field `field` as limits, each as the module documents. How many is
/// bounded by the frame; the store refuses more than
/// [`crate::rights::MAX_LIMITS`].
pub(super) fn read(f: &mut Fields, field: u64) -> Result<Vec<BotLimit>> {
    let values = f.array(field)?;
    let mut limits: Vec<BotLimit> = Vec::with_capacity(values.len());
    for value in values {
        let Array(pair) = value else {
            return Err(Invalid);
        };
        let [bot, Array(listed)] = pair.as_slice() else {
            return Err(Invalid);
        };
        let bot = id(bot)?;
        ensure(limits.last().is_none_or(|last| last.bot < bot))?;
        let mut may_ask: Vec<Id> = Vec::with_capacity(listed.len());
        for listed in listed {
            let listed = id(listed)?;
            ensure(listed != bot && may_ask.last().is_none_or(|last| *last < listed))?;
            may_ask.push(listed);
        }
        limits.push(BotLimit { bot, may_ask });
    }
    Ok(limits)
}

/// The `bot.limits.read` reply.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BotLimits {
    pub version: u64,
    pub limits: Vec<BotLimit>,
}

impl BotLimits {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![(1, Uint(self.version)), (2, value(&self.limits))])
    }

    /// A reply may hold any number of limits: one per bot of the caller.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::from_fields(Fields::decode(raw)?)
    }

    /// [`Self::decode`] of a reply already read into fields.
    pub fn from_fields(mut f: Fields) -> Result<Self> {
        let version = count(&mut f, 1)?;
        let limits = read(&mut f, 2)?;
        f.finish()?;
        Ok(Self { version, limits })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(bot: u8, may_ask: &[u8]) -> BotLimit {
        BotLimit {
            bot: [bot; 16],
            may_ask: may_ask.iter().map(|n| [*n; 16]).collect(),
        }
    }

    #[test]
    fn a_read_reply_round_trips_sorted() {
        let reply = BotLimits {
            version: 7,
            limits: vec![limit(3, &[5, 4]), limit(1, &[])],
        };
        let back = BotLimits::decode(&reply.encode()).unwrap();
        assert_eq!(back.version, 7);
        assert_eq!(back.limits, vec![limit(1, &[]), limit(3, &[4, 5])]);
    }

    #[test]
    fn a_limit_naming_its_own_bot_or_a_repeat_is_invalid() {
        let raw = |limits: super::super::Value| pack(vec![(1, Uint(0)), (2, limits)]);
        let pair = |bot: u8, listed: &[u8]| {
            Array(vec![
                bytes(&[bot; 16]),
                Array(listed.iter().map(|n| bytes(&[*n; 16])).collect()),
            ])
        };
        for bad in [
            Array(vec![pair(1, &[1])]),
            Array(vec![pair(1, &[2, 2])]),
            Array(vec![pair(1, &[3, 2])]),
            Array(vec![pair(2, &[]), pair(1, &[])]),
            Array(vec![pair(1, &[]), pair(1, &[])]),
            Array(vec![Array(vec![bytes(&[1; 15]), Array(vec![])])]),
        ] {
            assert!(BotLimits::decode(&raw(bad)).is_err());
        }
        assert!(BotLimits::decode(&raw(Array(vec![pair(1, &[2, 3])]))).is_ok());
    }
}
