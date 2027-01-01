//! `channel.unread`: how many messages after a position in each channel's main
//! list are unread for the caller. Served by servers that echo
//! [`FEATURE_UNREAD`](super::FEATURE_UNREAD). The request is a closed map;
//! the reply allows extensions.
//!
//! Request `{1: [[channel id, after], ...]}`, 1 to [`ID_PAGE`] entries.
//! Reply `{1: [count, ...]}`, one count per entry in the same order: the
//! messages with a sequence above both `after` and the retention floor that
//! are not removed and not the caller member's own as a person. A bot's
//! message is never own. A channel the caller cannot see counts 0. Unread
//! replies come with the channel (`ChannelSummary::unread_replies`).
use super::{bytes, directory::ID_PAGE, ensure, pack, Fields, Invalid, Result, Value::*, MAX};
use crate::Id;

pub const KIND: &str = "channel.unread";

/// The request body for these channels and positions.
pub fn request(asked: &[(Id, u64)]) -> Vec<u8> {
    let pairs = asked
        .iter()
        .map(|(channel, after)| Array(vec![bytes(channel), Uint(*after)]))
        .collect();
    pack(vec![(1, Array(pairs))])
}

/// The channels and positions of a request body.
pub fn parse(body: &[u8]) -> Result<Vec<(Id, u64)>> {
    let mut f = Fields::decode(body)?;
    let pairs = f.array(1)?;
    f.finish()?;
    ensure((1..=ID_PAGE as usize).contains(&pairs.len()))?;
    pairs
        .into_iter()
        .map(|pair| match pair {
            Array(pair) => match <[_; 2]>::try_from(pair) {
                Ok([Bytes(channel), Uint(after)]) if after <= MAX => {
                    Ok((channel.try_into().map_err(|_| Invalid)?, after))
                }
                _ => Err(Invalid),
            },
            _ => Err(Invalid),
        })
        .collect()
}

/// The reply body.
pub fn reply(counts: &[u64]) -> Vec<u8> {
    pack(vec![(1, Array(counts.iter().map(|n| Uint(*n)).collect()))])
}

/// The counts of a reply to a request of `asked` entries.
pub fn counts(mut reply: Fields, asked: usize) -> Result<Vec<u64>> {
    let counts = reply.array(1)?;
    ensure(counts.len() == asked)?;
    counts
        .into_iter()
        .map(|n| match n {
            Uint(n) if n <= MAX => Ok(n),
            _ => Err(Invalid),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_and_reply_round_trip_and_bounds_hold() {
        let asked = [([1; 16], 0), ([2; 16], MAX)];
        assert_eq!(parse(&request(&asked)).unwrap(), asked);
        let fields = |counts: &[u64]| Fields::decode(&reply(counts)).unwrap();
        assert_eq!(counts(fields(&[3, 0]), 2).unwrap(), vec![3, 0]);
        // One count too few or too many is refused.
        assert!(counts(fields(&[3]), 2).is_err());
        assert!(counts(fields(&[3, 0, 1]), 2).is_err());
        // Empty, too long, a short ID, a position past MAX, an unknown key.
        assert!(parse(&request(&[])).is_err());
        let full = [([7; 16], 1); ID_PAGE as usize];
        assert_eq!(parse(&request(&full)).unwrap().len(), ID_PAGE as usize);
        let over = [([7; 16], 1); ID_PAGE as usize + 1];
        assert!(parse(&request(&over)).is_err());
        let short = pack(vec![(
            1,
            Array(vec![Array(vec![bytes(&[1; 15]), Uint(0)])]),
        )]);
        assert!(parse(&short).is_err());
        let past = pack(vec![(
            1,
            Array(vec![Array(vec![bytes(&[1; 16]), Uint(MAX + 1)])]),
        )]);
        assert!(parse(&past).is_err());
        let extra = pack(vec![
            (1, Array(vec![Array(vec![bytes(&[1; 16]), Uint(0)])])),
            (2, Uint(1)),
        ]);
        assert!(parse(&extra).is_err());
        // A full request still fits one control frame.
        assert!(
            request(&[([0xff; 16], MAX); ID_PAGE as usize]).len() + 256 <= super::super::CONTROL
        );
    }
}
