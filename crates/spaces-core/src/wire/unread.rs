//! `channel.unread`: how much is unread for the caller in each channel.
//! Served by servers that echo [`FEATURE_UNREAD`](super::FEATURE_UNREAD). The
//! request is a closed map; the reply allows extensions.
//!
//! Request `{1: [[channel id, after], ...]}`, 1 to [`ID_PAGE`] entries.
//! Reply `{1: [count, ...], 2: [count, ...]}`, one of each per entry in the
//! same order. The first counts the main list above `after`, the second the
//! replies that count for the caller, which have places of their own. Neither
//! has what the caller wrote (a bot's message is never its owner's own), what
//! is removed, or what expired. A channel the caller cannot see counts 0.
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
pub fn reply(counts: &[(u64, u64)]) -> Vec<u8> {
    let (main, replies) = counts.iter().map(|(m, r)| (Uint(*m), Uint(*r))).unzip();
    pack(vec![(1, Array(main)), (2, Array(replies))])
}

/// The counts of a reply to a request of `asked` entries.
pub fn counts(mut reply: Fields, asked: usize) -> Result<Vec<(u64, u64)>> {
    let (main, replies) = (reply.array(1)?, reply.array(2)?);
    ensure(main.len() == asked && replies.len() == asked)?;
    main.into_iter()
        .zip(replies)
        .map(|pair| match pair {
            (Uint(main), Uint(replies)) if main.max(replies) <= MAX => Ok((main, replies)),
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
        let three = [(3, 0), (0, 2), (1, 1)];
        let fields = |n: usize| Fields::decode(&reply(&three[..n])).unwrap();
        assert_eq!(counts(fields(2), 2).unwrap(), three[..2]);
        // One count too few or too many is refused.
        assert!(counts(fields(1), 2).is_err());
        assert!(counts(fields(3), 2).is_err());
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
